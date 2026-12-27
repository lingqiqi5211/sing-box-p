//go:build with_ebpf && (linux || android)

package dialer

import (
	"context"
	"net"
	"runtime"
	"sync"
	"syscall"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"

	"github.com/database64128/tfo-go/v2"
)

// EBPFSelfBypassRegistry describes the socket hooks provided by sing-ebpf beta.3.
type EBPFSelfBypassRegistry interface {
	NeedsUserspaceRegistration() bool
	NeedsUserspaceUnregister() bool
	RegisterSocket(syscall.RawConn) (commonEBPF.SocketRegistration, error)
	SocketCookie(syscall.RawConn) (uint64, error)
	UnregisterSocket(commonEBPF.SocketRegistration) error
}

type ebpfSelfBypassRegistryProvider interface {
	EBPFSelfBypassRegistry() EBPFSelfBypassRegistry
}

func EBPFSelfBypassRegistryFrom(networkManager adapter.NetworkManager) EBPFSelfBypassRegistry {
	provider, loaded := networkManager.(ebpfSelfBypassRegistryProvider)
	if !loaded {
		return nil
	}
	return provider.EBPFSelfBypassRegistry()
}

// bindEBPFSelfBypassConnLifecycle pairs userspace socket registration with the
// returned connection's Close method. Kernel sock_release cleanup remains the
// fast path when available; this closes the gap on kernels where only the
// userspace registration fallback can be used.
func bindEBPFSelfBypassConnLifecycle(networkManager adapter.NetworkManager, conn net.Conn) net.Conn {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return conn
	}
	if !tracker.NeedsUserspaceUnregister() {
		return conn
	}
	if lazyConn, loaded := conn.(*slowOpenConn); loaded {
		lazyConn.setCloseHandler(func(tcpConn *net.TCPConn) {
			rawConn, err := tcpConn.SyscallConn()
			if err == nil {
				if cookie, cookieErr := tracker.SocketCookie(rawConn); cookieErr == nil {
					_ = tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie})
				}
			}
		})
		return conn
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return conn
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return conn
	}
	return &selfBypassConn{Conn: conn, cleanup: EBPFSelfBypassCleanup(networkManager, rawConn), rawConn: rawConn}
}

func bindEBPFSelfBypassPacketConnLifecycle(networkManager adapter.NetworkManager, conn net.PacketConn) net.PacketConn {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return conn
	}
	if !tracker.NeedsUserspaceUnregister() {
		return conn
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return conn
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return conn
	}
	return &selfBypassPacketConn{PacketConn: conn, cleanup: EBPFSelfBypassCleanup(networkManager, rawConn), rawConn: rawConn}
}

// RegisterEBPFSelfBypassSocket registers a bound socket (supporting
// syscall.Conn) after bind/connect succeeds, returning an idempotent cleanup
// callback that unregisters the socket cookie before close when userspace
// unregistration is required.
func RegisterEBPFSelfBypassSocket(networkManager adapter.NetworkManager, conn any) (func(), error) {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return nil, nil
	}
	syscallConn, ok := conn.(syscall.Conn)
	if !ok {
		return nil, nil
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	if !tracker.NeedsUserspaceRegistration() {
		return nil, nil
	}
	registration, err := tracker.RegisterSocket(rawConn)
	if err != nil {
		return nil, err
	}
	if !registration.Active() || !tracker.NeedsUserspaceUnregister() {
		return nil, nil
	}
	var once sync.Once
	cookie := registration.Cookie
	return func() {
		once.Do(func() {
			_ = tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie})
		})
	}, nil
}

// RegisterEBPFSelfBypassPacketConn records a successfully created packet
// socket. Callers must invoke this after ListenPacket succeeds: a
// net.ListenConfig control callback runs before bind and cannot unregister a
// cookie when the bind fails.
func RegisterEBPFSelfBypassPacketConn(networkManager adapter.NetworkManager, conn net.PacketConn) error {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return nil
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return nil
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return err
	}
	_, err = tracker.RegisterSocket(rawConn)
	return err
}

type selfBypassConn struct {
	net.Conn
	cleanup   func()
	rawConn   syscall.RawConn
	closeOnce sync.Once
	closeErr  error
}

func (c *selfBypassConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *selfBypassConn) SyscallConn() (syscall.RawConn, error) { return c.rawConn, nil }

// Only I/O may unwrap this adapter. The original owner must still close the
// wrapper to unregister the cookie before the socket FD is released.
func (c *selfBypassConn) Upstream() any           { return c.Conn }
func (c *selfBypassConn) ReaderReplaceable() bool { return true }
func (c *selfBypassConn) WriterReplaceable() bool { return true }

type selfBypassPacketConn struct {
	net.PacketConn
	cleanup   func()
	rawConn   syscall.RawConn
	closeOnce sync.Once
	closeErr  error
}

func (c *selfBypassPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.PacketConn.Close()
	})
	return c.closeErr
}

func (c *selfBypassPacketConn) SyscallConn() (syscall.RawConn, error) { return c.rawConn, nil }

func (c *selfBypassPacketConn) Upstream() any           { return c.PacketConn }
func (c *selfBypassPacketConn) ReaderReplaceable() bool { return true }
func (c *selfBypassPacketConn) WriterReplaceable() bool { return true }

// EBPFSelfBypassCleanup returns an idempotent cleanup callback for a socket
// registered by AppendEBPFSelfBypass. External socket owners should invoke it
// immediately before closing the socket when the runtime has no kernel release
// hook, such as Tailscale's custom packet listener path.
func EBPFSelfBypassCleanup(networkManager adapter.NetworkManager, rawConn syscall.RawConn) func() {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil || !tracker.NeedsUserspaceUnregister() {
		return nil
	}
	// Read the cookie before returning the callback. The socket may be closed
	// through another reference before the owner invokes this callback.
	cookie, err := tracker.SocketCookie(rawConn)
	if err != nil {
		return nil
	}
	var once sync.Once
	return func() {
		once.Do(func() { _ = tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie}) })
	}
}

// sing-tun exposes a control hook before binding each additional UDP socket.
// Release registrations for failed binds and removed members after each update.
type egressSocketRegistry struct {
	control.InterfaceFinder
	tracker EBPFSelfBypassRegistry
	access  sync.Mutex
	members map[uint64]syscall.RawConn
}

func (r *egressSocketRegistry) RegisterInterfaceUpdateCallback(update control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {
	return r.InterfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {
		update(interfaces)
		r.sweep(false)
	})
}

func (r *egressSocketRegistry) sweep(closing bool) {
	r.access.Lock()
	defer r.access.Unlock()
	for cookie, raw := range r.members {
		if closing || raw.Control(func(uintptr) {}) != nil {
			_ = r.tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie})
			delete(r.members, cookie)
		}
	}
	if closing {
		r.members = nil
	}
}

func (r *egressSocketRegistry) register(_, _ string, raw syscall.RawConn) error {
	r.access.Lock()
	defer r.access.Unlock()
	if r.members == nil {
		return net.ErrClosed
	}
	registration, err := r.tracker.RegisterSocket(raw)
	if err == nil && registration.Active() {
		r.members[registration.Cookie] = raw
	}
	return err
}

func (d *DefaultDialer) newUDPEgressConn(conn *net.UDPConn, options tun.UDPEgressOptions) net.PacketConn {
	tracker := d.selfBypassTracker()
	if tracker == nil || !tracker.NeedsUserspaceUnregister() {
		options.Control = AppendEBPFSelfBypass(d.networkManager, options.Control)
		return tun.NewUDPEgressConn(conn, options)
	}
	registry := &egressSocketRegistry{InterfaceFinder: options.InterfaceFinder, tracker: tracker, members: make(map[uint64]syscall.RawConn)}
	options.InterfaceFinder = registry
	options.Control = control.Append(options.Control, registry.register)
	pool := tun.NewUDPEgressConn(conn, options)
	registry.sweep(false)
	return WrapUDPPacketConnCleanup(pool, func() { registry.sweep(true) })
}

type selfBypassDialAttemptKey struct{}

type selfBypassDialAttempt struct {
	tracker EBPFSelfBypassRegistry
	access  sync.Mutex
	pending map[uint64]struct{}
	done    bool
}

var errSelfBypassDialDone = E.New("eBPF self-bypass dial attempt already finished")

func newSelfBypassDialAttempt(tracker EBPFSelfBypassRegistry) *selfBypassDialAttempt {
	return &selfBypassDialAttempt{tracker: tracker, pending: make(map[uint64]struct{})}
}

func (a *selfBypassDialAttempt) register(rawConn syscall.RawConn) error {
	registration, err := a.tracker.RegisterSocket(rawConn)
	if err != nil {
		return err
	}
	if !registration.Active() {
		return nil
	}
	cookie := registration.Cookie
	a.access.Lock()
	if a.done {
		a.access.Unlock()
		_ = a.tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie})
		return errSelfBypassDialDone
	}
	a.pending[cookie] = struct{}{}
	a.access.Unlock()
	return nil
}

// commit keeps the returned connection registered. It reports false when the
// winner cannot be identified, in which case cleanup must not run.
func (a *selfBypassDialAttempt) commit(conn net.Conn) bool {
	if conn == nil {
		return false
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return false
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return false
	}
	cookie, err := a.tracker.SocketCookie(rawConn)
	if err != nil {
		return false
	}
	a.access.Lock()
	delete(a.pending, cookie)
	a.access.Unlock()
	return true
}

func (a *selfBypassDialAttempt) cleanup() {
	a.access.Lock()
	a.done = true
	pending := make([]uint64, 0, len(a.pending))
	for cookie := range a.pending {
		pending = append(pending, cookie)
	}
	clear(a.pending)
	a.access.Unlock()
	for _, cookie := range pending {
		_ = a.tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie})
	}
}

func selfBypassDialAttemptFromContext(ctx context.Context) *selfBypassDialAttempt {
	if ctx == nil {
		return nil
	}
	attempt, _ := ctx.Value(selfBypassDialAttemptKey{}).(*selfBypassDialAttempt)
	return attempt
}

func appendEBPFSelfBypassDialer(networkManager adapter.NetworkManager, dialer *net.Dialer) {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return
	}
	baseControl := dialer.Control
	baseControlContext := dialer.ControlContext
	dialer.ControlContext = func(ctx context.Context, network, address string, rawConn syscall.RawConn) error {
		if baseControlContext != nil {
			if err := baseControlContext(ctx, network, address, rawConn); err != nil {
				return err
			}
		} else if baseControl != nil {
			if err := baseControl(network, address, rawConn); err != nil {
				return err
			}
		}
		if attempt := selfBypassDialAttemptFromContext(ctx); attempt != nil {
			return attempt.register(rawConn)
		}
		if !tracker.NeedsUserspaceRegistration() {
			return nil
		}
		_, err := tracker.RegisterSocket(rawConn)
		return err
	}
}

func (d *DefaultDialer) selfBypassTracker() EBPFSelfBypassRegistry {
	if d.networkManager == nil {
		return nil
	}
	tracker := EBPFSelfBypassRegistryFrom(d.networkManager)
	if tracker == nil {
		return nil
	}
	if !tracker.NeedsUserspaceRegistration() {
		return nil
	}
	return tracker
}

func (d *DefaultDialer) dialWithSelfBypass(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	return d.dialWithSelfBypassRetry(ctx, network, func(dialCtx context.Context) (net.Conn, error) {
		return dialer.DialContext(dialCtx, network, address)
	})
}

func (d *DefaultDialer) dialWithSelfBypassRetry(ctx context.Context, network string, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	for range ebpfOutboundPortRetries {
		conn, err := d.dialWithSelfBypassAttempt(ctx, dial)
		if err == nil || !ebpfOutboundPortCollided(d.networkManager, network, err) {
			return conn, err
		}
	}
	return d.dialWithSelfBypassAttempt(ctx, dial)
}

func (d *DefaultDialer) dialWithSelfBypassAttempt(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	tracker := d.selfBypassTracker()
	if tracker == nil {
		return dial(ctx)
	}
	attempt := newSelfBypassDialAttempt(tracker)
	dialContext := context.WithValue(ctx, selfBypassDialAttemptKey{}, attempt)
	conn, err := dial(dialContext)
	if err != nil {
		attempt.cleanup()
		return conn, err
	}
	if attempt.commit(conn) {
		attempt.cleanup()
	}
	return conn, nil
}

func (d *DefaultDialer) dialSlowWithSelfBypass(dialer *tfo.Dialer, ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	tracker := d.selfBypassTracker()
	if tracker == nil && !ebpfReservesOutboundPorts(d.networkManager) {
		return d.newSlowOpenConn(ctx, network, destination), nil
	}
	if dialer.DisableTFO || N.NetworkName(network) != N.NetworkTCP {
		address := destination.AddrString()
		switch N.NetworkName(network) {
		case N.NetworkTCP, N.NetworkUDP:
			address = destination.String()
		}
		return d.dialWithSelfBypass(ctx, dialer.Dialer, network, address)
	}
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &slowOpenConn{
		defaultDialer: d,
		dialer:        dialer,
		ctx:           dialCtx,
		cancel:        cancel,
		netns:         d.netns,
		network:       network,
		destination:   destination,
		create:        make(chan struct{}),
		done:          make(chan struct{}),
		dialFunc: func(dialCtx context.Context, dialer *tfo.Dialer, network string, address string, payload []byte) (net.Conn, error) {
			return d.dialWithSelfBypassRetry(dialCtx, network, func(attemptCtx context.Context) (net.Conn, error) {
				return dialer.DialContext(attemptCtx, network, address, payload)
			})
		},
	}, nil
}

// CloseUnclaimedEBPFSelfBypass releases a prepared self-bypass that no eBPF
// inbound claimed during initialization. The box registers it at construction,
// so it runs last when the box closes.
func CloseUnclaimedEBPFSelfBypass(networkManager adapter.NetworkManager) error {
	closer, loaded := networkManager.(interface {
		CloseUnclaimedEBPFSelfBypass() error
	})
	if !loaded {
		return nil
	}
	return closer.CloseUnclaimedEBPFSelfBypass()
}

func PrepareEBPFSelfBypass(networkManager adapter.NetworkManager, inbounds []option.Inbound) error {
	localInstances := 0
	localSocketAssign := false
	for _, inbound := range inbounds {
		switch inbound.Type {
		case C.TypeEBPF:
			ebpfOptions, loaded := inbound.Options.(*option.EBPFInboundOptions)
			if !loaded {
				return E.New("invalid eBPF inbound options")
			}
			localEnabled, _ := ebpfOptions.EffectiveEnablement()
			if localEnabled {
				localInstances++
				localSocketAssign = ebpfOptions.Local.DataPlane == "socket_assign"
			}
		}
	}
	if localInstances > 1 {
		return E.New("only one local or hybrid eBPF inbound is supported")
	}
	if localInstances == 0 {
		return nil
	}
	var tracker *commonEBPF.SelfBypass
	var err error
	if runtime.GOOS == "android" {
		tracker, err = commonEBPF.NewSelfBypassWithCapacity(commonEBPF.CompactSelfBypassSocketCapacity)
	} else {
		tracker, err = commonEBPF.NewSelfBypass()
	}
	if err != nil {
		return err
	}
	setter, loaded := networkManager.(interface {
		SetEBPFSelfBypass(*commonEBPF.SelfBypass) error
	})
	if !loaded {
		_ = tracker.Close()
		return E.New("network manager does not support eBPF self-bypass sockets")
	}
	if err = setter.SetEBPFSelfBypass(tracker); err != nil {
		_ = tracker.Close()
		return err
	}
	if setter, loaded := networkManager.(interface{ SetEBPFLocalSocketAssign(bool) }); loaded {
		setter.SetEBPFLocalSocketAssign(localSocketAssign)
	}
	return nil
}

// AppendEBPFSelfBypass appends the eBPF self-bypass registration callback to a
// socket control chain. It is also used by integrations that create sockets
// outside DefaultDialer, such as endpoint-specific network stacks.
func AppendEBPFSelfBypass(networkManager adapter.NetworkManager, controlFunc control.Func) control.Func {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return controlFunc
	}
	selfBypassFunc := func(_ string, _ string, rawConn syscall.RawConn) error {
		if !tracker.NeedsUserspaceRegistration() {
			return nil
		}
		_, err := tracker.RegisterSocket(rawConn)
		return err
	}
	return control.Append(controlFunc, selfBypassFunc)
}
