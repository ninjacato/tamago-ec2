// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package netstack makes the sockets of a service at ring 3 from the
// kernel's network stack: it implements proc.Network with gVisor's TCP
// endpoints, used without blocking.
package netstack

import (
	"bytes"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/ninjacato/tamago-ec2/proc"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

// backlog is the number of established connections a listening socket
// holds for the service to accept, as for the kernel's own listeners.
const backlog = 4096

// Network is a proc.Network on a gVisor stack.
type Network struct {
	Stack *stack.Stack
}

const allEvents = waiter.ReadableEvents | waiter.WritableEvents |
	waiter.EventHUp | waiter.EventErr | waiter.EventRdHUp

// socket is a proc.Socket on a TCP endpoint. proc calls Read from one
// goroutine at a time, and likewise Write.
type socket struct {
	ep tcpip.Endpoint
	wq *waiter.Queue
	// own is the queue of a socket this package created; accepted
	// endpoints bring theirs.
	own    waiter.Queue
	entry  waiter.Entry
	notify func(proc.Events)
	hooked bool

	// Kept here so that a call allocates nothing.
	dst tcpip.SliceWriter
	src bytes.Reader
}

func (n *Network) endpoint() (*socket, error) {
	s := &socket{}
	s.wq = &s.own
	ep, err := n.Stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, s.wq)
	if err != nil {
		return nil, errnoOf(err)
	}
	s.ep = ep
	return s, nil
}

// Listen implements proc.Network.
func (n *Network) Listen(port uint16) (proc.Socket, error) {
	s, err := n.endpoint()
	if err != nil {
		return nil, err
	}
	if err := s.ep.Bind(tcpip.FullAddress{Port: port}); err != nil {
		s.ep.Close()
		return nil, errnoOf(err)
	}
	if err := s.ep.Listen(backlog); err != nil {
		s.ep.Close()
		return nil, errnoOf(err)
	}
	return s, nil
}

// Dial implements proc.Network.
func (n *Network) Dial(to netip.AddrPort) (proc.Socket, error) {
	if !to.Addr().Is4() {
		return nil, proc.Errno(abi.ErrInvalid)
	}
	s, err := n.endpoint()
	if err != nil {
		return nil, err
	}
	addr := tcpip.FullAddress{Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}
	switch err := s.ep.Connect(addr).(type) {
	case nil, *tcpip.ErrConnectStarted:
		return s, nil
	default:
		s.ep.Close()
		return nil, errnoOf(err)
	}
}

func events(m waiter.EventMask) (ev proc.Events) {
	if m&(waiter.ReadableEvents|waiter.EventRdHUp) != 0 {
		ev |= abi.EventRead
	}
	if m&waiter.WritableEvents != 0 {
		ev |= abi.EventWrite
	}
	if m&(waiter.EventHUp|waiter.EventErr) != 0 {
		// The connection is over or has failed: whatever the service
		// waits for, trying again now tells it.
		ev |= abi.EventRead | abi.EventWrite
	}
	return ev
}

// NotifyEvent implements waiter.EventListener.
func (s *socket) NotifyEvent(m waiter.EventMask) {
	if ev := events(m); ev != 0 {
		s.notify(ev)
	}
}

func (s *socket) Notify(f func(proc.Events)) {
	s.notify = f
	s.entry.Init(s, allEvents)
	s.wq.EventRegister(&s.entry)
	s.hooked = true
}

func (s *socket) Ready() proc.Events {
	return events(s.ep.Readiness(allEvents))
}

func (s *socket) Accept() (proc.Socket, error) {
	ep, wq, err := s.ep.Accept(nil)
	if err != nil {
		return nil, errnoOf(err)
	}
	return &socket{ep: ep, wq: wq}, nil
}

func (s *socket) Read(p []byte) (int, error) {
	s.dst = p
	res, err := s.ep.Read(&s.dst, tcpip.ReadOptions{})
	s.dst = nil
	switch err.(type) {
	case nil:
		return res.Count, nil
	case *tcpip.ErrClosedForReceive:
		return 0, nil
	}
	return 0, errnoOf(err)
}

func (s *socket) Write(p []byte) (int, error) {
	s.src.Reset(p)
	n, err := s.ep.Write(&s.src, tcpip.WriteOptions{})
	s.src.Reset(nil)
	if err != nil && n == 0 {
		return 0, errnoOf(err)
	}
	return int(n), nil
}

func (s *socket) Shutdown(read, write bool) error {
	var flags tcpip.ShutdownFlags
	if read {
		flags |= tcpip.ShutdownRead
	}
	if write {
		flags |= tcpip.ShutdownWrite
	}
	if err := s.ep.Shutdown(flags); err != nil {
		return errnoOf(err)
	}
	return nil
}

func (s *socket) Err() error {
	switch tcp.EndpointState(s.ep.State()) {
	case tcp.StateConnecting, tcp.StateSynSent, tcp.StateSynRecv:
		// Neither connected nor failed yet.
		return proc.ErrWouldBlock
	}
	if err := s.ep.LastError(); err != nil {
		return errnoOf(err)
	}
	return nil
}

func addrPort(a tcpip.FullAddress, err tcpip.Error) netip.AddrPort {
	switch {
	case err != nil:
		return netip.AddrPort{}
	case a.Addr.Len() != 4:
		// A listener on every address.
		return netip.AddrPortFrom(netip.IPv4Unspecified(), a.Port)
	}
	return netip.AddrPortFrom(netip.AddrFrom4(a.Addr.As4()), a.Port)
}

func (s *socket) Addrs() (local, remote netip.AddrPort) {
	return addrPort(s.ep.GetLocalAddress()), addrPort(s.ep.GetRemoteAddress())
}

func (s *socket) Close() {
	if s.hooked {
		// Returns when no notification is running any more.
		s.wq.EventUnregister(&s.entry)
		s.hooked = false
	}
	s.ep.Close()
}

// errnoOf turns the stack's error into the number the service gets.
func errnoOf(err tcpip.Error) proc.Errno {
	switch err.(type) {
	case *tcpip.ErrWouldBlock, *tcpip.ErrNoBufferSpace:
		return abi.ErrAgain
	case *tcpip.ErrConnectionRefused:
		return abi.ErrConnRefused
	case *tcpip.ErrConnectionReset:
		return abi.ErrConnReset
	case *tcpip.ErrConnectionAborted, *tcpip.ErrAborted:
		return abi.ErrConnAborted
	case *tcpip.ErrTimeout:
		return abi.ErrTimedOut
	case *tcpip.ErrHostUnreachable, *tcpip.ErrHostDown:
		return abi.ErrHostUnreach
	case *tcpip.ErrNetworkUnreachable, *tcpip.ErrNoNet:
		return abi.ErrNetUnreach
	case *tcpip.ErrPortInUse, *tcpip.ErrAlreadyBound, *tcpip.ErrNoPortAvailable:
		return abi.ErrAddrInUse
	case *tcpip.ErrNotConnected:
		return abi.ErrNotConn
	case *tcpip.ErrClosedForSend:
		return abi.ErrPipe
	case *tcpip.ErrInvalidEndpointState, *tcpip.ErrBadAddress, *tcpip.ErrBadLocalAddress:
		return abi.ErrInvalid
	case *tcpip.ErrAlreadyConnecting, *tcpip.ErrConnectStarted:
		return abi.ErrInProgress
	}
	return abi.ErrIO
}
