// Package rxgro feeds received Ethernet frames to a gVisor stack, merging
// consecutive TCP segments of a connection into one packet on the way
// (generic receive offload), so that the stack runs and acknowledges once
// per merged packet instead of once per frame.
package rxgro

import (
	"encoding/binary"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/stack/gro"
)

// inbound passes packets leaving the coalescer to the stack through link.
type inbound struct{ link *channel.Endpoint }

func (d inbound) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.link.InjectInbound(proto, pkt)
}

func (inbound) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// Receiver delivers frames to the stack behind a channel endpoint. Its
// methods must all be called from one goroutine.
//
// Merged packets reach the stack marked as checksum-validated, because the
// coalescer verified each segment and the merged packet's checksum field is
// stale. This relies on the stack keeping that mark for an endpoint without
// CapabilityRXChecksumOffload. Packets that are not merged are verified by
// the stack as before.
type Receiver struct {
	link *channel.Endpoint
	gro  gro.GRO
	// enabled is false when frames go to the stack one by one.
	enabled bool
	hold    int64 // nanoseconds a segment may wait for the next one
	now     func() int64

	// pending is set when a packet went into gro since the last flush;
	// gro does not say whether it kept the packet. since is when Poll
	// first saw pending set.
	pending bool
	since   int64
	// urgent is set when a frame too short to be held arrived since the
	// last flush; Poll then flushes without waiting.
	urgent bool
}

// maxBareHeaders is the largest frame that can consist of headers only:
// Ethernet plus the longest IPv4 and TCP headers. Shorter frames are mostly
// bare ACKs, which gro never keeps.
const maxBareHeaders = header.EthernetMinimumSize + header.IPv4MaximumHeaderSize + header.TCPHeaderMaximumSize

// New returns a Receiver that passes every frame straight to link.
func New(link *channel.Endpoint) *Receiver {
	return &Receiver{link: link}
}

// Coalesce turns merging on. A TCP data segment waits up to hold for the
// next one of its connection; a segment with PSH set, and anything that is
// not a TCP data segment, is never held. now is a monotonic clock in
// nanoseconds.
func (r *Receiver) Coalesce(hold time.Duration, now func() int64) {
	r.enabled = true
	r.hold = int64(hold)
	r.now = now
	r.gro.Init(true)
	r.gro.Dispatcher = inbound{r.link}
}

// Receive handles one Ethernet frame. The frame is copied, so the caller may
// reuse it as soon as Receive returns.
func (r *Receiver) Receive(frame []byte) {
	if len(frame) < header.EthernetMinimumSize {
		return
	}
	proto := tcpip.NetworkProtocolNumber(binary.BigEndian.Uint16(frame[12:14]))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize,
		Payload:            buffer.MakeWithData(frame[header.EthernetMinimumSize:]),
	})
	copy(pkt.LinkHeader().Push(header.EthernetMinimumSize), frame[:header.EthernetMinimumSize])
	if r.enabled && (proto == header.IPv4ProtocolNumber || proto == header.IPv6ProtocolNumber) {
		pkt.NetworkProtocolNumber = proto
		r.gro.Enqueue(pkt)
		r.pending = true
		if len(frame) <= maxBareHeaders {
			// Waiting would only keep the receive loop spinning
			// through a stream of ACKs. Anything gro did keep is
			// flushed with it, which preserves the order.
			r.urgent = true
		}
	} else {
		r.link.InjectInbound(proto, pkt)
	}
	pkt.DecRef()
}

// Poll is to be called after each batch of Receive calls, and repeatedly
// while it returns true. It hands held segments to the stack once the oldest
// has waited for the hold time, or at once if a short frame arrived, and
// reports whether any are still held.
func (r *Receiver) Poll() bool {
	if !r.pending {
		return false
	}
	if r.hold > 0 && !r.urgent {
		now := r.now()
		if r.since == 0 {
			r.since = now
		}
		if now-r.since < r.hold {
			return true
		}
	}
	r.gro.Flush()
	r.pending = false
	r.urgent = false
	r.since = 0
	return false
}
