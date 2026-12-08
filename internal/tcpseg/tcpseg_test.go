package tcpseg

import (
	"bytes"
	"math/rand"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// packet builds a TCP packet the way the stack hands it to a link with host
// GSO: headers pushed, payload spread over views of the given sizes, and the
// TCP checksum field not a valid checksum.
func packet(t *testing.T, v6 bool, payload []byte, views []int, mss uint16, flags header.TCPFlags) *stack.PacketBuffer {
	t.Helper()
	var buf buffer.Buffer
	rest := payload
	for i := 0; len(rest) > 0; i++ {
		n := min(views[i%len(views)], len(rest))
		buf.Append(buffer.NewViewWithData(append([]byte(nil), rest[:n]...)))
		rest = rest[n:]
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 120, Payload: buf})
	const tcpLen = header.TCPMinimumSize + 12
	tcp := header.TCP(pkt.TransportHeader().Push(tcpLen))
	tcp.Encode(&header.TCPFields{SrcPort: 8080, DstPort: 40000, SeqNum: 0xfffffff0, AckNum: 77,
		DataOffset: tcpLen, Flags: flags, WindowSize: 1000})
	for i := header.TCPMinimumSize; i < tcpLen; i++ {
		tcp[i] = header.TCPOptionNOP
	}
	tcp.SetChecksum(0xbeef)
	if v6 {
		pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
		ip := header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize))
		ip.Encode(&header.IPv6Fields{PayloadLength: uint16(tcpLen + len(payload)), TransportProtocol: header.TCPProtocolNumber,
			HopLimit: 64, SrcAddr: tcpip.AddrFromSlice(bytes.Repeat([]byte{0xfd, 1}, 8)), DstAddr: tcpip.AddrFromSlice(bytes.Repeat([]byte{0xfd, 2}, 8))})
		pkt.GSOOptions = stack.GSO{Type: stack.GSOTCPv6, NeedsCsum: true, MSS: mss}
	} else {
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(header.IPv4MinimumSize + tcpLen + len(payload)), ID: 0xffff, TTL: 64,
			Protocol: uint8(header.TCPProtocolNumber), SrcAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), DstAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2})})
		pkt.GSOOptions = stack.GSO{Type: stack.GSOTCPv4, NeedsCsum: true, MSS: mss}
	}
	return pkt
}

func TestSegment(t *testing.T) {
	eth := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x00}
	rng := rand.New(rand.NewSource(1))
	for _, v6 := range []bool{false, true} {
		for _, tc := range []struct {
			size  int
			mss   uint16
			views []int
		}{
			{0, 1438, []int{1}},
			{1, 1438, []int{1}},
			{1438, 1438, []int{1438}},
			{1439, 1438, []int{7, 1001, 3}},
			{32000, 1438, []int{4096}},
			{32000, 1437, []int{333, 1, 2048}},
			{5000, 0, []int{999}},
		} {
			payload := make([]byte, tc.size)
			rng.Read(payload)
			flags := header.TCPFlagAck | header.TCPFlagPsh | header.TCPFlagFin | header.TCPFlagCwr
			pkt := packet(t, v6, payload, tc.views, tc.mss, flags)
			var s Segmenter
			var got []byte
			frames := 0
			ok := s.Segment(pkt, eth, func(hdr []byte, parts [][]byte) bool {
				frame := append([]byte(nil), hdr...)
				for _, p := range parts {
					frame = append(frame, p...)
				}
				if !bytes.Equal(frame[:14], eth) {
					t.Fatalf("frame %d: ethernet header %x", frames, frame[:14])
				}
				var tcp header.TCP
				var src, dst tcpip.Address
				if v6 {
					ip := header.IPv6(frame[14:])
					if int(ip.PayloadLength()) != len(frame)-14-header.IPv6MinimumSize {
						t.Fatalf("frame %d: IPv6 payload length %d", frames, ip.PayloadLength())
					}
					src, dst = ip.SourceAddress(), ip.DestinationAddress()
					tcp = header.TCP(frame[14+header.IPv6MinimumSize:])
				} else {
					ip := header.IPv4(frame[14:])
					if int(ip.TotalLength()) != len(frame)-14 || !ip.IsChecksumValid() {
						t.Fatalf("frame %d: bad IPv4 length %d or checksum", frames, ip.TotalLength())
					}
					if want := uint16(0xffff + frames); ip.ID() != want {
						t.Fatalf("frame %d: IP ID %#x, want %#x", frames, ip.ID(), want)
					}
					src, dst = ip.SourceAddress(), ip.DestinationAddress()
					tcp = header.TCP(frame[14+header.IPv4MinimumSize:])
				}
				data := tcp.Payload()
				if tc.mss != 0 && len(data) > int(tc.mss) {
					t.Fatalf("frame %d: %d payload bytes exceed MSS %d", frames, len(data), tc.mss)
				}
				x := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(tcp)))
				if checksum.Checksum(tcp, x) != 0xffff {
					t.Fatalf("frame %d: bad TCP checksum", frames)
				}
				if want := uint32(0xfffffff0) + uint32(len(got)); tcp.SequenceNumber() != want {
					t.Fatalf("frame %d: sequence %#x, want %#x", frames, tcp.SequenceNumber(), want)
				}
				last := len(got)+len(data) == len(payload)
				want := header.TCPFlagAck
				if last {
					want |= header.TCPFlagPsh | header.TCPFlagFin
				}
				if frames == 0 {
					want |= header.TCPFlagCwr
				}
				if tcp.Flags() != want {
					t.Fatalf("frame %d: flags %v, want %v", frames, tcp.Flags(), want)
				}
				got = append(got, data...)
				frames++
				return true
			})
			if !ok || !bytes.Equal(got, payload) {
				t.Fatalf("v6=%v size=%d: ok=%v, reassembled %d of %d bytes", v6, tc.size, ok, len(got), len(payload))
			}
			wantFrames := 1
			if tc.mss != 0 && tc.size > 0 {
				wantFrames = (tc.size + int(tc.mss) - 1) / int(tc.mss)
			}
			if frames != wantFrames {
				t.Fatalf("v6=%v size=%d: %d frames, want %d", v6, tc.size, frames, wantFrames)
			}
			pkt.DecRef()
		}
	}
}
