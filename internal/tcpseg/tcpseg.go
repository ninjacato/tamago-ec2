// Package tcpseg cuts large TCP packets from the network stack into frames.
//
// A link endpoint that declares stack.HostGSOSupported receives TCP packets
// of up to its GSOMaxSize, with the segment size in pkt.GSOOptions.MSS and
// the TCP checksum left for the link to complete. The TCP, IP and link
// layers of the stack then run once per large packet instead of once per
// frame. Linux does the same just above a driver whose device has no TCP
// segmentation offload.
package tcpseg

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const maxHeaders = header.EthernetMinimumSize + header.IPv6MinimumSize + header.TCPHeaderMaximumSize

// Segmenter holds the scratch space for Segment. It is not safe for
// concurrent use.
type Segmenter struct {
	hdr   [maxHeaders]byte
	frags [][]byte
}

// Segment splits pkt, a TCP packet over IPv4 or IPv6 whose GSOOptions.Type
// is not GSONone, into frames carrying at most GSOOptions.MSS bytes of TCP
// payload each. For every frame it calls emit with the complete Ethernet,
// IP and TCP headers and the payload as slices of pkt's own data. Both
// arguments are valid only until emit returns. The checksums of every frame
// are complete.
//
// eth is the Ethernet header to put on every frame. Segment stops early and
// returns false if emit returns false or pkt is not a TCP packet it can
// split.
func (s *Segmenter) Segment(pkt *stack.PacketBuffer, eth []byte, emit func(headers []byte, payload [][]byte) bool) bool {
	ipHdr := pkt.NetworkHeader().Slice()
	tcpHdr := pkt.TransportHeader().Slice()
	ipLen, tcpLen := len(ipHdr), len(tcpHdr)
	v4 := pkt.NetworkProtocolNumber == header.IPv4ProtocolNumber
	if len(eth) != header.EthernetMinimumSize || tcpLen < header.TCPMinimumSize ||
		(v4 && ipLen < header.IPv4MinimumSize) || (!v4 && ipLen != header.IPv6MinimumSize) ||
		len(eth)+ipLen+tcpLen > len(s.hdr) {
		return false
	}
	hdr := s.hdr[:len(eth)+ipLen+tcpLen]
	copy(hdr, eth)
	ip := hdr[len(eth) : len(eth)+ipLen]
	tcp := header.TCP(hdr[len(eth)+ipLen:])
	copy(ip, ipHdr)
	copy(tcp, tcpHdr)

	total := pkt.Data().Size()
	mss := int(pkt.GSOOptions.MSS)
	if mss == 0 || mss > total {
		mss = total
	}
	seq := tcp.SequenceNumber()
	flags := tcp.Flags()
	var id uint16
	var src, dst []byte
	if v4 {
		id = header.IPv4(ip).ID()
		src, dst = ip[12:16], ip[16:20]
	} else {
		src, dst = ip[8:24], ip[24:40]
	}
	// The part of the pseudo-header that is the same for every frame.
	pseudo := checksum.Checksum(src, 0)
	pseudo = checksum.Checksum(dst, pseudo)
	pseudo = checksum.Checksum([]byte{0, uint8(header.TCPProtocolNumber)}, pseudo)

	// Cursor into the payload: slice index and offset within it. The
	// packet's slices start with the two headers.
	slices := pkt.AsSlices()
	si, so := 0, 0
	for skip := ipLen + tcpLen; skip > 0 && si < len(slices); {
		if n := len(slices[si]) - so; n <= skip {
			skip -= n
			si, so = si+1, 0
		} else {
			so += skip
			skip = 0
		}
	}

	for off := 0; ; {
		seg := min(mss, total-off)
		last := off+seg == total

		payload := s.frags[:0]
		var sum checksum.Checksumer
		for n := seg; n > 0; {
			b := slices[si][so:]
			if len(b) > n {
				b = b[:n]
				so += n
			} else {
				si, so = si+1, 0
			}
			if len(b) > 0 {
				payload = append(payload, b)
				sum.Add(b)
				n -= len(b)
			}
		}
		s.frags = payload[:0]

		if v4 {
			h := header.IPv4(ip)
			h.SetTotalLength(uint16(ipLen + tcpLen + seg))
			h.SetID(id)
			h.SetChecksum(0)
			h.SetChecksum(^h.CalculateChecksum())
			id++
		} else {
			header.IPv6(ip).SetPayloadLength(uint16(tcpLen + seg))
		}
		tcp.SetSequenceNumber(seq + uint32(off))
		f := flags
		if !last {
			f &^= header.TCPFlagFin | header.TCPFlagPsh
		}
		if off > 0 {
			f &^= header.TCPFlagCwr
		}
		tcp.SetFlags(uint8(f))
		tcp.SetChecksum(0)
		var length [2]byte
		binary.BigEndian.PutUint16(length[:], uint16(tcpLen+seg))
		x := checksum.Checksum(length[:], pseudo)
		x = checksum.Checksum(tcp, x)
		tcp.SetChecksum(^checksum.Combine(x, sum.Checksum()))

		if !emit(hdr, payload) {
			return false
		}
		off += seg
		if off >= total {
			return true
		}
	}
}
