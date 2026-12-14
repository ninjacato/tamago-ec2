// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package dhcp is a minimal DHCPv4 client that speaks to a DHCP server
// (natlab's virtual one or a real-world server like the AWS VPC one)
// over a board-supplied RawEthDev. It runs before any gVisor stack is
// attached and hands back a Lease the caller can use to configure the
// stack.
//
// Packet construction and parsing use github.com/insomniacslk/dhcp.
// We only own the Ethernet + IPv4 + UDP framing around it, because
// that library's transport (nclient4) requires AF_PACKET which we
// don't have pre-netstack.
package dhcp

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// Logf receives diagnostic messages. It defaults to no-op because
// tamago/UEFI callers must avoid slow firmware-backed logging in the
// MMIO/DMA path; demo-ena points this at ena.RingLog.Logf.
var Logf = func(string, ...any) {}

// RawEthDev is the minimum interface the DHCP client needs from a board's
// raw Ethernet device: send a frame, and install a frame callback for
// incoming frames. Microvm wraps a virtio network device; UEFI wraps a thin
// SNP-backed adapter. The DHCP client clears the RX handler on return.
type RawEthDev interface {
	// Tx sends one Ethernet frame (header + payload).
	Tx(frame []byte)
	// SetRxHandler installs a callback invoked for each received frame.
	// Passing nil disables the callback.
	SetRxHandler(f func(frame []byte))
}

const (
	ethernetTypeIPv4 = 0x0800
	ipProtoUDP       = 17
	dhcpServerPort   = 67
	dhcpClientPort   = 68
)

// Lease captures what we learned from the server. IPv4 only.
type Lease struct {
	IP      netip.Addr
	Prefix  int
	Gateway netip.Addr
	DNS     netip.Addr
	Server  netip.Addr
	MTU     int // interface MTU (option 26), 0 if the server sent none
}

func leaseFromPacket(p *dhcpv4.DHCPv4) Lease {
	var l Lease
	if v4, ok := netip.AddrFromSlice(p.YourIPAddr.To4()); ok && !v4.IsUnspecified() {
		l.IP = v4
	}
	if m := p.SubnetMask(); m != nil {
		prefix, _ := net.IPMask(m).Size()
		l.Prefix = prefix
	}
	if rs := p.Router(); len(rs) > 0 {
		if a, ok := netip.AddrFromSlice(rs[0].To4()); ok {
			l.Gateway = a
		}
	}
	if ds := p.DNS(); len(ds) > 0 {
		if a, ok := netip.AddrFromSlice(ds[0].To4()); ok {
			l.DNS = a
		}
	}
	if mtu, err := dhcpv4.GetUint16(dhcpv4.OptionInterfaceMTU, p.Options); err == nil {
		l.MTU = int(mtu)
	}
	if s := p.ServerIdentifier(); s != nil {
		if a, ok := netip.AddrFromSlice(s.To4()); ok {
			l.Server = a
		}
	}
	return l
}

// Run does DISCOVER/OFFER/REQUEST/ACK over dev and returns the lease.
// It takes over dev's RX callback while running and clears it on return.
//
// After OFFER, Run also starts replying to ARP queries for the offered
// IP with our MAC. AWS VPC's DHCP server ignores the BOOTP "broadcast"
// flag and unicast-delivers the ACK, which requires it to first resolve
// yiaddr via ARP. Without our ARP replies, the ACK never arrives.
func Run(dev RawEthDev, mac net.HardwareAddr, timeout time.Duration) (*Lease, error) {
	replies := make(chan *dhcpv4.DHCPv4, 8)

	var (
		claimedIPMu sync.Mutex
		claimedIP   netip.Addr // yiaddr we're ARP-responding for
	)
	dev.SetRxHandler(func(frame []byte) {
		if p, ok := parseDHCPFrame(frame); ok {
			select {
			case replies <- p:
			default:
			}
			return
		}
		claimedIPMu.Lock()
		ip := claimedIP
		claimedIPMu.Unlock()
		if ip.IsValid() {
			if reply, ok := buildARPReplyForQuery(frame, mac, ip); ok {
				Logf("dhcp: replying to ARP who-has %v", ip)
				dev.Tx(reply)
			}
		}
	})
	defer dev.SetRxHandler(nil)

	deadline := time.Now().Add(timeout)
	var xid dhcpv4.TransactionID
	binary.BigEndian.PutUint32(xid[:], rand.Uint32())

	discover, err := dhcpv4.NewDiscovery(mac,
		dhcpv4.WithTransactionID(xid),
		dhcpv4.WithClientIP(net.IPv4zero),
		dhcpv4.WithBroadcast(false),
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainNameServer,
			dhcpv4.OptionInterfaceMTU,
		),
		dhcpv4.WithOption(dhcpv4.OptClientIdentifier(append([]byte{1}, mac...))),
	)
	if err != nil {
		return nil, fmt.Errorf("build DISCOVER: %w", err)
	}
	offer, err := sendAndWait(dev, mac, discover.ToBytes(), replies, xid, dhcpv4.MessageTypeOffer, deadline, "DISCOVER", "OFFER")
	if err != nil {
		return nil, err
	}
	offerLease := leaseFromPacket(offer)
	Logf("dhcp: OFFER yiaddr=%v server=%v", offerLease.IP, offerLease.Server)

	// Start answering ARP queries for the offered IP now that we
	// expect the server to unicast-deliver the ACK (AWS VPC ignores
	// the BOOTP broadcast flag).
	claimedIPMu.Lock()
	claimedIP = offerLease.IP
	claimedIPMu.Unlock()

	// Pre-seed the gateway's ARP cache with a gratuitous ARP in
	// case it doesn't probe before ACK delivery.
	dev.Tx(buildGratuitousARP(mac, offerLease.IP))

	// Set BOOTP flags.broadcast=1 so AWS VPC's DHCP server broadcasts
	// the ACK rather than unicasting it to yiaddr. Without broadcast,
	// the server would need to ARP-resolve yiaddr first — AWS's DHCP
	// implementation apparently doesn't, so the unicast ACK never
	// reaches us. (Linux succeeds without broadcast because its IP
	// stack responds to the server's probe with a gratuitous ARP
	// announcement from initramfs/ipconfig; we don't have an IP stack
	// yet at this point.)
	request, err := dhcpv4.NewRequestFromOffer(offer,
		dhcpv4.WithTransactionID(xid),
		dhcpv4.WithBroadcast(true),
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainNameServer,
			dhcpv4.OptionInterfaceMTU,
		),
		dhcpv4.WithOption(dhcpv4.OptClientIdentifier(append([]byte{1}, mac...))),
	)
	if err != nil {
		return nil, fmt.Errorf("build REQUEST: %w", err)
	}
	ack, err := sendAndWait(dev, mac, request.ToBytes(), replies, xid, dhcpv4.MessageTypeAck, deadline, "REQUEST", "ACK")
	if err != nil {
		return nil, err
	}
	ackLease := leaseFromPacket(ack)
	Logf("dhcp: ACK ip=%v/%d gw=%v dns=%v",
		ackLease.IP, ackLease.Prefix, ackLease.Gateway, ackLease.DNS)
	return &ackLease, nil
}

// sendAndWait retransmits sendMsg every second until a reply with the
// given xid and msgType arrives, or deadline passes.
func sendAndWait(dev RawEthDev, mac net.HardwareAddr, sendMsg []byte, ch chan *dhcpv4.DHCPv4, xid dhcpv4.TransactionID, msgType dhcpv4.MessageType, deadline time.Time, sendName, wantName string) (*dhcpv4.DHCPv4, error) {
	const retryInterval = time.Second
	tries := 0
	for time.Now().Before(deadline) {
		if err := sendDHCPBroadcast(dev, mac, sendMsg); err != nil {
			return nil, fmt.Errorf("send %s: %w", sendName, err)
		}
		tries++
		Logf("dhcp: %s sent (try %d, xid=%08x)", sendName, tries, binary.BigEndian.Uint32(xid[:]))

		wait := retryInterval
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		if reply := waitForReply(ch, xid, msgType, wait); reply != nil {
			return reply, nil
		}
	}
	return nil, fmt.Errorf("awaiting %s: timeout after %d tries", wantName, tries)
}

// waitForReply blocks up to wait for a reply matching xid + msgType.
// Replies with other xids/types are silently discarded.
func waitForReply(ch chan *dhcpv4.DHCPv4, xid dhcpv4.TransactionID, msgType dhcpv4.MessageType, wait time.Duration) *dhcpv4.DHCPv4 {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case r := <-ch:
			if r.TransactionID == xid && r.MessageType() == msgType {
				return r
			}
		case <-t.C:
			return nil
		}
	}
}

// parseDHCPFrame decodes an incoming Ethernet frame as a DHCPv4 reply.
// Returns (nil, false) if the frame isn't DHCP or fails parsing.
func parseDHCPFrame(frame []byte) (*dhcpv4.DHCPv4, bool) {
	if len(frame) < 14+20+8+240 {
		return nil, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != ethernetTypeIPv4 {
		return nil, false
	}
	ip := frame[14:]
	if ip[0]>>4 != 4 || ip[9] != ipProtoUDP {
		return nil, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if len(ip) < ihl+8 {
		return nil, false
	}
	udp := ip[ihl:]
	if binary.BigEndian.Uint16(udp[0:2]) != dhcpServerPort ||
		binary.BigEndian.Uint16(udp[2:4]) != dhcpClientPort {
		return nil, false
	}
	p, err := dhcpv4.FromBytes(udp[8:])
	if err != nil {
		return nil, false
	}
	return p, true
}

// sendDHCPBroadcast wraps a DHCP payload in Eth/IPv4/UDP broadcast and
// writes it to dev. UDP checksum is computed correctly (with pseudo-
// header) since AWS VPC's DHCP server may drop packets with bogus or
// missing checksums — RFC 768 allows 0 but some middleboxes enforce.
func sendDHCPBroadcast(dev RawEthDev, srcMAC net.HardwareAddr, payload []byte) error {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], dhcpClientPort)
	binary.BigEndian.PutUint16(udp[2:4], dhcpServerPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)

	ip := make([]byte, 20)
	ip[0] = 0x45 // v4, ihl=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(udp)))
	ip[8] = 64 // TTL
	ip[9] = ipProtoUDP
	// src 0.0.0.0, dst 255.255.255.255
	for i := 16; i < 20; i++ {
		ip[i] = 0xff
	}
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))
	binary.BigEndian.PutUint16(udp[6:8], udpChecksum(ip[12:16], ip[16:20], udp))

	frame := make([]byte, 0, 14+len(ip)+len(udp))
	frame = append(frame, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	frame = append(frame, srcMAC...)
	frame = append(frame, byte(ethernetTypeIPv4>>8), byte(ethernetTypeIPv4&0xff))
	frame = append(frame, ip...)
	frame = append(frame, udp...)
	dev.Tx(frame)
	return nil
}

// ipChecksum computes the IPv4 header checksum.
func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// udpChecksum computes the UDP checksum over the UDP header + data,
// including the IPv4 pseudo-header (src4, dst4, proto, udp-length).
// The checksum field inside udp must be 0 on entry.
func udpChecksum(src4, dst4, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src4[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src4[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst4[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst4[2:4]))
	sum += uint32(ipProtoUDP)
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i:]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	c := ^uint16(sum)
	// UDP checksum of 0 is reserved to mean "none"; if the real
	// checksum came out zero, send 0xffff instead (RFC 768).
	if c == 0 {
		c = 0xffff
	}
	return c
}

// buildGratuitousARP builds a broadcast ARP announcement — an ARP
// request where both sender and target proto-address are our IP.
func buildGratuitousARP(srcMAC net.HardwareAddr, ip netip.Addr) []byte {
	ip4 := ip.As4()
	p := make([]byte, 42)
	for i := 0; i < 6; i++ {
		p[i] = 0xff
	}
	copy(p[6:12], srcMAC)
	p[12], p[13] = 0x08, 0x06
	p[14], p[15] = 0, 1
	p[16], p[17] = 0x08, 0x00
	p[18], p[19] = 6, 4
	p[20], p[21] = 0, 1
	copy(p[22:28], srcMAC)
	copy(p[28:32], ip4[:])
	copy(p[38:42], ip4[:])
	return p
}

// buildARPReplyForQuery parses frame as an ARP request for wantIP and,
// if it matches, builds a unicast ARP reply claiming wantIP is at our
// MAC. Returns (nil, false) for anything else.
func buildARPReplyForQuery(frame []byte, ourMAC net.HardwareAddr, wantIP netip.Addr) ([]byte, bool) {
	if len(frame) < 14+28 {
		return nil, false
	}
	if frame[12] != 0x08 || frame[13] != 0x06 {
		return nil, false
	}
	arp := frame[14:]
	if arp[0] != 0 || arp[1] != 1 || arp[2] != 0x08 || arp[3] != 0 ||
		arp[4] != 6 || arp[5] != 4 || arp[6] != 0 || arp[7] != 1 {
		return nil, false
	}
	var tpa [4]byte
	copy(tpa[:], arp[24:28])
	if tpa != wantIP.As4() {
		return nil, false
	}

	var sha [6]byte
	copy(sha[:], arp[8:14])
	var spa [4]byte
	copy(spa[:], arp[14:18])
	ip4 := wantIP.As4()

	reply := make([]byte, 42)
	copy(reply[0:6], sha[:])
	copy(reply[6:12], ourMAC)
	reply[12], reply[13] = 0x08, 0x06
	reply[14], reply[15] = 0, 1
	reply[16], reply[17] = 0x08, 0x00
	reply[18], reply[19] = 6, 4
	reply[20], reply[21] = 0, 2
	copy(reply[22:28], ourMAC)
	copy(reply[28:32], ip4[:])
	copy(reply[32:38], sha[:])
	copy(reply[38:42], spa[:])
	return reply, true
}
