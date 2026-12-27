//go:build linux

package tun

import (
	"context"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat"

	"golang.org/x/sys/unix"
)

// The platform owns the TCP listener. Mirror the sing-tun DNS relay on the
// app side so Android can still hand IPv6 DNS packets across the root boundary.
func (s *platformRedirectServer) start() error {
	o := &s.inbound.tunOptions
	if o.DNSModeOrDefault() == tun.DNSModeHijack {
		v4, err := o.Inet4DNSAddress()
		if err != nil {
			return err
		}
		if len(v4) > 0 {
			s.dns4 = v4[0]
		}
		v6, err := o.Inet6DNSAddress()
		if err != nil {
			return err
		}
		if len(v6) > 0 {
			s.dns6 = v6[0]
			if err = s.startPacketRelay(); err != nil {
				return err
			}
		}
	}
	s.connections = make(map[*net.TCPConn]struct{})
	go s.serve()
	return nil
}

func (s *platformRedirectServer) localDNSSource(addr netip.Addr) bool {
	if addr.IsLinkLocalUnicast() || addr.IsLoopback() {
		return true
	}
	o := &s.inbound.tunOptions
	prefixes := o.Inet4Address
	if addr.Is6() {
		prefixes = o.Inet6Address
	}
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	finder := s.inbound.networkManager.InterfaceFinder()
	if finder == nil {
		return false
	}
	for _, iface := range finder.Interfaces() {
		bridge := slices.Contains(o.BridgeInterface, iface.Name)
		for _, prefix := range iface.Addresses {
			if prefix.Addr().Unmap() == addr || (!bridge && prefix.Addr().IsGlobalUnicast() && prefix.Contains(addr)) {
				return true
			}
		}
	}
	return false
}

func (s *platformRedirectServer) Close() error {
	s.access.Lock()
	connections := s.connections
	s.connections = nil
	s.access.Unlock()
	if s.cancelPacket != nil {
		s.cancelPacket()
	}
	err := common.Close(s.TCPListener, s.packet, common.PtrOrNil(s.peer))
	for conn := range connections {
		_ = conn.SetLinger(0)
		_ = conn.Close()
	}
	return err
}

func (s *platformRedirectServer) packetFileDescriptor() (int, error) {
	if s.peer == nil {
		return 0, os.ErrInvalid
	}
	return control.Conn0(s.peer, func(fd uintptr) (int, error) {
		return unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	})
}

func (s *platformRedirectServer) startPacketRelay() error {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(pair[0]), "redirect-packet")
	defer file.Close()
	s.peer = os.NewFile(uintptr(pair[1]), "redirect-packet-peer")
	s.packet, err = net.FileConn(file)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(s.inbound.ctx)
	s.cancelPacket = cancel
	go s.readPackets(ctx)
	return nil
}

// sing-tun redirect_packet.go encodes source IPv6, source port, destination
// IPv6 and interface index in network byte order. Echo this header on reply.
const redirectHeaderSize = 16 + 2 + 16 + 4

type redirectReply struct {
	conn   net.Conn
	header [redirectHeaderSize]byte
}

func (r *redirectReply) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	_, err := r.conn.Write(append(r.header[:], buffer.Bytes()...))
	return err
}

func (s *platformRedirectServer) readPackets(ctx context.Context) {
	// The relay header identifies the original flow, including the incoming
	// interface. Only the address delivered to the router is rewritten.
	var nat *udpnat.Service[[redirectHeaderSize]byte]
	if len(s.inbound.tunOptions.DNSAddress) > 0 {
		nat = udpnat.NewEx[[redirectHeaderSize]byte](int64(time.Minute/time.Second), (*autoRedirectHandler)(s.inbound))
	}
	buffer := make([]byte, redirectHeaderSize+math.MaxUint16)
	destination := M.SocksaddrFrom(s.dns6, 53)
	for {
		n, err := s.packet.Read(buffer)
		if err != nil {
			return
		}
		if n < redirectHeaderSize {
			continue
		}
		reply := &redirectReply{conn: s.packet, header: [redirectHeaderSize]byte(buffer)}
		source := M.SocksaddrFrom(netip.AddrFrom16([16]byte(buffer)), binary.BigEndian.Uint16(buffer[16:]))
		payload := buffer[redirectHeaderSize:n]
		if nat == nil {
			s.inbound.NewDNSPacket(payload, source, destination, reply)
		} else {
			packet := buf.NewSize(len(payload))
			_, _ = packet.Write(payload)
			nat.NewPacketEx(ctx, reply.header, packet, source, destination, func(N.PacketConn) N.PacketWriter { return reply })
		}
	}
}
