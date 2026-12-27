//go:build linux

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

type redirectDNSRouter struct {
	adapter.Router
	requests chan adapter.InboundContext
}

func (r *redirectDNSRouter) HijackDNSPacket(_ context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	r.requests <- metadata
	_ = writer.WritePacket(buf.As(bytes.Clone(payload)), metadata.Source)
}

func (r *redirectDNSRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	defer onClose(nil)
	defer conn.Close()
	r.requests <- metadata
	for {
		packet := buf.NewPacket()
		if _, err := conn.ReadPacket(packet); err != nil {
			packet.Release()
			return
		}
		if err := conn.WritePacket(packet, metadata.Source); err != nil {
			return
		}
	}
}

func TestPlatformRedirectIPv6DNSRelay(t *testing.T) {
	t.Run("implicit", func(t *testing.T) { testRedirectDNS(t, false) })
	t.Run("custom", func(t *testing.T) { testRedirectDNS(t, true) })
}

func testRedirectDNS(t *testing.T, custom bool) {
	inbound := newRedirectListenerTestInbound(nil)
	if custom {
		inbound.tunOptions.DNSAddress = []netip.Addr{netip.MustParseAddr("fd00::2")}
	}
	inbound.tunOptions.DNSMode = tun.DNSModeHijack
	inbound.tunOptions.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fd00::1/126")}
	router := &redirectDNSRouter{requests: make(chan adapter.InboundContext, 1)}
	inbound.router = router
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	server := &platformRedirectServer{TCPListener: listener, inbound: inbound}
	defer server.Close()
	if err = server.start(); err != nil {
		t.Fatal(err)
	}
	fd, err := server.packetFileDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "relay-test")
	peer, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err = peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 38)
	copy(packet, netip.MustParseAddr("fd00::3").AsSlice())
	binary.BigEndian.PutUint16(packet[16:], 1024)
	copy(packet[18:], netip.MustParseAddr("2001:db8::1").AsSlice())
	binary.BigEndian.PutUint32(packet[34:], 7)
	packet = append(packet, []byte("query")...)
	for _, flow := range []struct{ host, iface byte }{{1, 7}, {2, 7}, {2, 8}} {
		packet[33], packet[37] = flow.host, flow.iface
		if _, err = peer.Write(packet); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 128)
		n, err := peer.Read(reply)
		if err != nil || !bytes.Equal(reply[:n], packet) {
			t.Fatalf("flow %v reply: %x, err: %v", flow, reply[:n], err)
		}
		select {
		case metadata := <-router.requests:
			if metadata.Source.String() != "[fd00::3]:1024" || metadata.Destination.String() != "[fd00::2]:53" {
				t.Fatalf("unexpected DNS tuple: %s -> %s", metadata.Source, metadata.Destination)
			}
		default:
			t.Fatalf("missing distinct session for %v", flow)
		}
	}
}

type redirectTCPRouter struct {
	adapter.Router
	accepted chan struct{}
	readDone chan error
}

func (r *redirectTCPRouter) RouteConnectionEx(_ context.Context, conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
	close(r.accepted)
	_, err := conn.Read(make([]byte, 1))
	onClose(err)
	r.readDone <- err
}

func TestPlatformRedirectClosesAcceptedTCP(t *testing.T) {
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	inbound := newRedirectListenerTestInbound(nil)
	router := &redirectTCPRouter{accepted: make(chan struct{}), readDone: make(chan error, 1)}
	inbound.router = router
	server := &platformRedirectServer{TCPListener: listener, inbound: inbound}
	if err = server.start(); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTimeout("tcp6", listener.Addr().String(), 2*time.Second)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case <-router.accepted:
	case <-time.After(2 * time.Second):
		server.Close()
		t.Fatal("no accepted connection")
	}
	if err = server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-router.readDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read exit: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server close left a blocked TCP reader")
	}
}
