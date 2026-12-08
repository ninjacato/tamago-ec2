package rxgro

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const mtu = 1500

func newStack(t *testing.T, addr byte) (*stack.Stack, *channel.Endpoint, tcpip.Address) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	link := channel.New(512, mtu, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	ip := tcpip.AddrFrom4([4]byte{10, 0, 0, addr})
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: ip, PrefixLen: 24},
	}
	if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s, link, ip
}

// frame turns a packet leaving a channel endpoint into an Ethernet frame.
func frame(pkt *stack.PacketBuffer) []byte {
	f := make([]byte, header.EthernetMinimumSize, header.EthernetMinimumSize+pkt.Size())
	binary.BigEndian.PutUint16(f[12:], uint16(pkt.NetworkProtocolNumber))
	for _, v := range pkt.AsSlices() {
		f = append(f, v...)
	}
	return f
}

// TestTransfer sends data from one stack to another whose receive side goes
// through a Receiver, corrupting some frames on the way. The data must
// arrive intact, and with coalescing the receiving stack must see fewer
// packets than frames.
func TestTransfer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		coalesce bool
		hold     time.Duration
	}{
		{"direct", false, 0},
		{"coalesce", true, 0},
		{"coalesce with hold", true, 200 * time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, senderLink, _ := newStack(t, 1)
			receiver, receiverLink, receiverIP := newStack(t, 2)
			defer sender.Destroy()
			defer receiver.Destroy()

			r := New(receiverLink)
			if tc.coalesce {
				r.Coalesce(tc.hold, func() int64 { return time.Now().UnixNano() })
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			// Sender to receiver, through r. Every 97th data frame
			// has one payload byte flipped.
			frames, corrupted := 0, 0
			pumped := make(chan struct{})
			go func() {
				defer close(pumped)
				for ctx.Err() == nil {
					pkt := senderLink.Read()
					if pkt == nil {
						if !r.Poll() {
							time.Sleep(20 * time.Microsecond)
						}
						continue
					}
					f := frame(pkt)
					pkt.DecRef()
					frames++
					if len(f) > 1000 && frames%97 == 0 {
						f[len(f)-5] ^= 0x40
						corrupted++
					}
					r.Receive(f)
				}
			}()
			// Receiver to sender, unchanged.
			back := New(senderLink)
			go func() {
				for {
					pkt := receiverLink.ReadContext(ctx)
					if pkt == nil {
						return
					}
					f := frame(pkt)
					pkt.DecRef()
					back.Receive(f)
				}
			}()

			listenAddr := tcpip.FullAddress{NIC: 1, Addr: receiverIP, Port: 80}
			listener, err := gonet.ListenTCP(receiver, listenAddr, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			want := make([]byte, 4<<20)
			rand.New(rand.NewSource(1)).Read(want)
			sent := make(chan error, 1)
			go func() {
				conn, err := gonet.DialTCP(sender, listenAddr, ipv4.ProtocolNumber)
				if err != nil {
					sent <- err
					return
				}
				_, err = conn.Write(want)
				conn.Close()
				sent <- err
			}()

			conn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("read: %v after %d bytes", err, len(got))
			}
			if err := <-sent; err != nil {
				t.Fatalf("send: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("received %d bytes that differ from the %d sent", len(got), len(want))
			}
			cancel()
			<-pumped

			stats := receiver.Stats()
			delivered := stats.TCP.ValidSegmentsReceived.Value()
			bad := stats.TCP.ChecksumErrors.Value()
			t.Logf("%d frames, %d corrupted, %d segments accepted by TCP, %d checksum errors",
				frames, corrupted, delivered, bad)
			if corrupted == 0 || bad != uint64(corrupted) {
				t.Errorf("TCP counted %d checksum errors, want %d", bad, corrupted)
			}
			if tc.coalesce && delivered*2 > uint64(frames) {
				t.Errorf("coalescing delivered %d segments for %d frames", delivered, frames)
			}
			if !tc.coalesce && delivered+bad != uint64(frames) {
				t.Errorf("direct delivery: %d segments + %d bad for %d frames", delivered, bad, frames)
			}
		})
	}
}

// TestHold checks that Poll keeps segments until the hold time has passed.
func TestHold(t *testing.T) {
	_, link, _ := newStack(t, 2)
	clock := int64(1000)
	r := New(link)
	r.Coalesce(50*time.Microsecond, func() int64 { return clock })
	if r.Poll() {
		t.Fatal("Poll reports held segments before any frame")
	}
	f := make([]byte, maxBareHeaders+1)
	binary.BigEndian.PutUint16(f[12:], uint16(header.IPv4ProtocolNumber))
	r.Receive(f)
	if !r.Poll() {
		t.Fatal("Poll flushed at once")
	}
	clock += 49_000
	if !r.Poll() {
		t.Fatal("Poll flushed before the hold time")
	}
	clock += 1_000
	if r.Poll() {
		t.Fatal("Poll still holding after the hold time")
	}

	// A frame short enough to be a bare ACK ends the wait.
	r.Receive(f)
	r.Receive(f[:maxBareHeaders])
	if r.Poll() {
		t.Fatal("Poll holding after a short frame")
	}
}
