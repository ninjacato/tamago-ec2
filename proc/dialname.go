// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package proc

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ninjacato/tamago-ec2/user/abi"
)

const (
	// resolveTimeout bounds how long the kernel works on a name.
	resolveTimeout = 30 * time.Second
	// maxResolving is the most names the kernel resolves for a service
	// at a time. A resolution runs to its end even when the service has
	// closed the socket: the resolver shares one query among all who ask
	// for a name, but starts another for each one that is abandoned, so
	// a service that dials and closes in a loop would otherwise leave a
	// query behind every time.
	maxResolving = 16
)

// nameSocket is the socket of SysDialName. Until the name is resolved it
// is a socket that is still connecting; from then on it is the socket the
// network made, or one that has failed.
type nameSocket struct {
	net     Network
	resolve func(context.Context, string) ([]netip.Addr, error)
	host    string
	port    uint16
	// resolving is the service's count of resolutions under way.
	resolving *atomic.Int32

	// inner is set once, when the connection has been started.
	inner atomic.Pointer[innerSocket]

	// mu orders the resolving goroutine against Close, so that Close
	// returns only when that goroutine notifies no more.
	mu     sync.Mutex
	notify func(Events)
	err    error
	closed bool
}

type innerSocket struct{ Socket }

// validName reports whether host looks like a host name. Addresses written
// as text are not names: they go through SysDial and its permission.
func validName(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		case c == '.' && i > 0 && host[i-1] != '.':
		default:
			return false
		}
	}
	return host != ""
}

// reachable reports whether a service may connect to an address at all,
// by name or by address. Neither whoever answers for an allowed name nor
// a generous permission for addresses may lead the service to the machine
// itself or to the link's own services, such as the instance metadata
// service: that one hands out the machine's credentials, with which the
// service could fetch what the kernel keeps from it.
func reachable(a netip.Addr) bool {
	return a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() &&
		!a.IsUnspecified() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// run resolves the name and starts the connection.
func (n *nameSocket) run() {
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	addrs, err := n.resolve(ctx, n.host)
	timedOut := ctx.Err() != nil
	cancel()
	n.resolving.Add(-1)

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return
	}
	var s Socket
	switch {
	case timedOut:
		err = Errno(abi.ErrTimedOut)
	case err != nil:
		if _, ok := err.(Errno); !ok {
			err = Errno(abi.ErrNoName)
		}
	default:
		err = Errno(abi.ErrNoName)
		for _, a := range addrs {
			if a = a.Unmap(); a.Is4() {
				if !reachable(a) {
					err = Errno(abi.ErrAccess)
					continue
				}
				if nd, ok := n.net.(NameDialer); ok {
					s, err = nd.DialName(n.host, netip.AddrPortFrom(a, n.port))
				} else {
					s, err = n.net.Dial(netip.AddrPortFrom(a, n.port))
				}
				break
			}
		}
	}
	if err != nil {
		n.err = err
		n.notify(abi.EventRead | abi.EventWrite)
		return
	}
	s.Notify(n.notify)
	n.inner.Store(&innerSocket{s})
	// The service may have asked already; the connection may be there
	// already.
	if ev := s.Ready(); ev != 0 {
		n.notify(ev)
	}
}

func (n *nameSocket) Notify(f func(Events)) { n.notify = f }

func (n *nameSocket) failed() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.err
}

func (n *nameSocket) Ready() Events {
	if s := n.inner.Load(); s != nil {
		return s.Ready()
	}
	if n.failed() != nil {
		return abi.EventRead | abi.EventWrite
	}
	return 0
}

func (n *nameSocket) Err() error {
	if s := n.inner.Load(); s != nil {
		return s.Err()
	}
	if err := n.failed(); err != nil {
		return err
	}
	return ErrWouldBlock
}

func (n *nameSocket) Accept() (Socket, error) { return nil, Errno(abi.ErrInvalid) }

func (n *nameSocket) Read(p []byte) (int, error) {
	if s := n.inner.Load(); s != nil {
		return s.Read(p)
	}
	return 0, Errno(abi.ErrNotConn)
}

func (n *nameSocket) Write(p []byte) (int, error) {
	if s := n.inner.Load(); s != nil {
		return s.Write(p)
	}
	return 0, Errno(abi.ErrNotConn)
}

func (n *nameSocket) Shutdown(read, write bool) error {
	if s := n.inner.Load(); s != nil {
		return s.Shutdown(read, write)
	}
	return Errno(abi.ErrNotConn)
}

func (n *nameSocket) Addrs() (local, remote netip.AddrPort) {
	if s := n.inner.Load(); s != nil {
		return s.Addrs()
	}
	return
}

// Peer implements PeerSocket.
func (n *nameSocket) Peer() (service, protocol string, certificate []byte, ok bool) {
	if s := n.inner.Load(); s != nil {
		if ps, isPeer := s.Socket.(PeerSocket); isPeer {
			return ps.Peer()
		}
	}
	return "", "", nil, false
}

func (n *nameSocket) Close() {
	n.mu.Lock()
	n.closed = true
	s := n.inner.Load()
	n.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

// dialName carries out SysDialName.
func (p *Process) dialName(va, size, port uint64) uint64 {
	if size == 0 || size > abi.MaxName || port == 0 || port > 0xffff {
		return errno(abi.ErrInvalid)
	}
	raw, ok := p.userBytes(va, size)
	if !ok {
		return errno(abi.ErrFault)
	}
	// A copy: the service can change its memory at any time.
	host := string(raw)
	if !validName(host) {
		return errno(abi.ErrInvalid)
	}
	if p.cfg.DialName == nil || p.cfg.Resolve == nil || !p.cfg.DialName(host, uint16(port)) {
		return errno(abi.ErrAccess)
	}
	if p.resolving.Add(1) > maxResolving {
		p.resolving.Add(-1)
		return errno(abi.ErrAgain)
	}
	n := &nameSocket{net: p.cfg.Network, resolve: p.cfg.Resolve, host: host, port: uint16(port), resolving: &p.resolving}
	k, e := p.addSock(n, false)
	if k == nil {
		p.resolving.Add(-1)
		return e
	}
	go n.run()
	return uint64(k.h)
}
