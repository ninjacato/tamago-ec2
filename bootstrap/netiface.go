// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// stackNICID is the number of the one interface in the stack.
const stackNICID = tcpip.NICID(1)

// stackOptions names the protocols of the stack: IPv4 with ARP, and TCP,
// UDP and ICMP on it.
func stackOptions() stack.Options {
	return stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			icmp.NewProtocol4,
			udp.NewProtocol,
		},
	}
}

// netInterface is the network stack with its one interface and the link
// the driver feeds.
type netInterface struct {
	NICID tcpip.NICID
	Stack *stack.Stack
	Link  *channel.Endpoint
}

// enableICMP binds an ICMP endpoint to the interface's address.
func (iface *netInterface) enableICMP() error {
	var wq waiter.Queue
	ep, tcpErr := iface.Stack.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &wq)
	if tcpErr != nil {
		return fmt.Errorf("ICMP endpoint: %v", tcpErr)
	}
	addr, tcpErr := iface.Stack.GetMainNICAddress(iface.NICID, ipv4.ProtocolNumber)
	if tcpErr != nil {
		return fmt.Errorf("interface address: %v", tcpErr)
	}
	if tcpErr := ep.Bind(tcpip.FullAddress{Addr: addr.Address, NIC: iface.NICID}); tcpErr != nil {
		return fmt.Errorf("bind ICMP endpoint: %v", tcpErr)
	}
	return nil
}

// fullAddress converts the address of a net.Addr ("ip:port" or "ip") for
// the stack. A nil address gives the zero value.
func fullAddress(a net.Addr) (tcpip.FullAddress, error) {
	if a == nil {
		return tcpip.FullAddress{}, nil
	}
	s := a.String()
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return toFullAddress(ap.Addr(), ap.Port())
	}
	if s == "" {
		return tcpip.FullAddress{}, nil
	}
	if host, port, err := net.SplitHostPort(s); err == nil && host == "" {
		// ":port", any local address
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return tcpip.FullAddress{}, fmt.Errorf("address %q: %w", s, err)
		}
		return tcpip.FullAddress{Port: uint16(p)}, nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return tcpip.FullAddress{}, fmt.Errorf("address %q: %w", s, err)
	}
	return toFullAddress(ip, 0)
}

func toFullAddress(ip netip.Addr, port uint16) (tcpip.FullAddress, error) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return tcpip.FullAddress{}, fmt.Errorf("address %v is not IPv4", ip)
	}
	if ip.IsUnspecified() {
		return tcpip.FullAddress{Port: port}, nil
	}
	return tcpip.FullAddress{Addr: tcpip.AddrFrom4(ip.As4()), Port: port}, nil
}

// Socket is net.SocketFunc for code in the kernel: it makes Go's net
// package open its TCP and UDP sockets on the stack.
func (iface *netInterface) Socket(ctx context.Context, network string, family, sotype int, laddr, raddr net.Addr) (any, error) {
	if family != syscall.AF_INET {
		return nil, errors.New("unsupported address family")
	}
	local, err := fullAddress(laddr)
	if err != nil {
		return nil, err
	}
	remote, err := fullAddress(raddr)
	if err != nil {
		return nil, err
	}

	switch network {
	case "udp", "udp4":
		if sotype != syscall.SOCK_DGRAM {
			return nil, errors.New("unsupported socket type")
		}
		var l, r *tcpip.FullAddress
		if laddr != nil {
			l = &local
		}
		if raddr != nil {
			r = &remote
		}
		c, err := gonet.DialUDP(iface.Stack, l, r, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		return c, nil
	case "tcp", "tcp4":
		if sotype != syscall.SOCK_STREAM {
			return nil, errors.New("unsupported socket type")
		}
		if raddr != nil {
			c, err := gonet.DialContextTCP(ctx, iface.Stack, remote, ipv4.ProtocolNumber)
			if err != nil {
				return nil, err
			}
			return c, nil
		}
		l, err := gonet.ListenTCP(iface.Stack, local, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		return l, nil
	}
	return nil, errors.New("unsupported network")
}
