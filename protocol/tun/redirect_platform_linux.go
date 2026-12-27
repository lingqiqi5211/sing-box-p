//go:build linux

package tun

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

type platformAutoRedirect struct {
	inbound        *Inbound
	redirectServer *platformRedirectServer
	sessionAccess  sync.Mutex
	session        adapter.AutoRedirectSession
}

func newPlatformAutoRedirect(inbound *Inbound) (tun.AutoRedirect, error) {
	return &platformAutoRedirect{inbound: inbound}, nil
}

func (r *platformAutoRedirect) Start() error {
	handler := (*autoRedirectHandler)(r.inbound)
	listenAddress := netip.IPv4Unspecified()
	if len(r.inbound.tunOptions.Inet6Address) > 0 {
		listenAddress = netip.IPv6Unspecified()
	}
	// Android isolates loopback traffic between users. The root service must
	// create the listener so cloned/work-profile apps can reach it; passing an
	// app-owned socket to root to configure it does not change its identity.
	fd, err := r.inbound.platformInterface.CreateAutoRedirectListener(listenAddress.Is6())
	if err != nil {
		return E.Cause(err, "create redirect listener")
	}
	listener, err := autoRedirectListenerFromFD(fd)
	if err != nil {
		return E.Cause(err, "adopt redirect listener")
	}
	redirectServer := &platformRedirectServer{TCPListener: listener, inbound: r.inbound}
	if err = redirectServer.start(); err != nil {
		_ = redirectServer.Close()
		return E.Cause(err, "start redirect server")
	}
	session, err := r.inbound.platformInterface.CreateAutoRedirect(adapter.AutoRedirectOptions{
		TunOptions:                     &r.inbound.tunOptions,
		TableName:                      "sing-box",
		RedirectPort:                   redirectServer.Port(),
		RedirectListenerFileDescriptor: redirectServer.ListenerFileDescriptor,
		RedirectPacketFileDescriptor:   redirectServer.packetFileDescriptor,
		RouteAddressSetFileDescriptor:  r.routeAddressSetFileDescriptor,
		Handler:                        handler,
	})
	if err != nil {
		_ = redirectServer.Close()
		return err
	}
	r.redirectServer = redirectServer
	r.sessionAccess.Lock()
	r.session = session
	r.sessionAccess.Unlock()
	return nil
}

// platformRedirectServer accepts the root-owned listener without requiring a
// fork-specific sing-tun API. Root configures transparent IPv6 on the same socket.
type platformRedirectServer struct {
	*net.TCPListener
	inbound      *Inbound
	dns4, dns6   netip.Addr
	packet       net.Conn
	peer         *os.File
	cancelPacket context.CancelFunc
	access       sync.Mutex
	connections  map[*net.TCPConn]struct{}
}

func (s *platformRedirectServer) Port() uint16 {
	return M.AddrPortFromNet(s.Addr()).Port()
}

func (s *platformRedirectServer) ListenerFileDescriptor() (int, error) {
	return control.Conn0(s.TCPListener, func(fd uintptr) (int, error) {
		return unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	})
}

func (s *platformRedirectServer) serve() {
	defer s.TCPListener.Close()
	var retryDelay time.Duration
	for {
		conn, err := s.AcceptTCP()
		if err != nil {
			if E.IsClosed(err) {
				return
			}
			if netError, ok := err.(net.Error); ok && netError.Temporary() {
				if retryDelay == 0 {
					retryDelay = 5 * time.Millisecond
				} else {
					retryDelay = min(retryDelay*2, time.Second)
				}
				timer := time.NewTimer(retryDelay)
				select {
				case <-s.inbound.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			s.inbound.logger.Error("serve redirect listener: ", err)
			return
		}
		retryDelay = 0
		source := M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
		var destination M.Socksaddr
		if !source.IsIPv4() {
			destination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
		} else {
			originalDestination, destinationErr := control.GetOriginalDestination(conn)
			if destinationErr != nil {
				_ = conn.SetLinger(0)
				_ = conn.Close()
				s.inbound.logger.Error("get redirect destination: ", destinationErr)
				continue
			}
			destination = M.SocksaddrFromNetIP(originalDestination).Unwrap()
		}
		if destination.Port == 53 && s.localDNSSource(source.Addr) {
			if source.IsIPv4() && s.dns4.IsValid() {
				destination.Addr = s.dns4
			} else if !source.IsIPv4() && s.dns6.IsValid() {
				destination.Addr = s.dns6
			}
		}
		s.access.Lock()
		if s.connections == nil {
			s.access.Unlock()
			_ = conn.Close()
			return
		}
		s.connections[conn] = struct{}{}
		s.access.Unlock()
		go (*autoRedirectHandler)(s.inbound).NewConnectionEx(s.inbound.ctx, conn, source, destination, func(error) {
			s.access.Lock()
			delete(s.connections, conn)
			s.access.Unlock()
		})
	}
}

// autoRedirectListenerFromFD consumes fd on both success and failure.
func autoRedirectListenerFromFD(fd int) (*net.TCPListener, error) {
	file := os.NewFile(uintptr(fd), "redirect-listener")
	if file == nil {
		return nil, os.ErrInvalid
	}
	defer file.Close()
	// FileListener duplicates fd; the temporary file must still be closed.
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	tcpListener, loaded := listener.(*net.TCPListener)
	if !loaded {
		_ = listener.Close()
		return nil, E.New("redirect listener is not TCP")
	}
	return tcpListener, nil
}

func (r *platformAutoRedirect) routeAddressSetFileDescriptor() (int, error) {
	include, exclude := r.inbound.routeAddressSetPrefixes()
	var pipeFds [2]int
	err := unix.Pipe2(pipeFds[:], unix.O_CLOEXEC)
	if err != nil {
		return 0, E.Cause(err, "create route address set pipe")
	}
	writer := os.NewFile(uintptr(pipeFds[1]), "route-address-set")
	go func() {
		writeErr := srs.WriteRouteAddressSet(writer, include, exclude)
		if writeErr != nil {
			r.inbound.logger.Error("write route address set: ", writeErr)
		}
		_ = writer.Close()
	}()
	return pipeFds[0], nil
}

func (r *platformAutoRedirect) UpdateRouteAddressSet() error {
	r.sessionAccess.Lock()
	session := r.session
	r.sessionAccess.Unlock()
	if session == nil {
		return nil
	}
	return session.UpdateRouteAddressSet()
}

func (r *platformAutoRedirect) Close() error {
	r.sessionAccess.Lock()
	session := r.session
	r.sessionAccess.Unlock()
	return common.Close(common.PtrOrNil(r.redirectServer), session)
}
