// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package proc

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ninjacato/tamago-ec2/user/abi"
)

const (
	defaultSockets = 1024
	// The handle must fit beside the event bits in an entry of the
	// event ring.
	maxSockets = 1 << 20
)

// sock is one socket of a service.
type sock struct {
	p        *Process
	h        uint32
	s        Socket
	listener bool
	// want holds the Event bits the service waits for. A call that
	// returns ErrAgain sets its bit; the notification that clears a bit
	// puts one entry in the event ring. So the ring never holds more
	// than one entry per socket and direction that the service has not
	// asked for again.
	want atomic.Uint32
	// A service may call from several threads at once. The network's
	// sockets allow that, but two receives must not share one arming of
	// the event.
	rmu, wmu sync.Mutex
}

// sockTable maps handles to sockets. Looking a handle up takes no lock.
type sockTable struct {
	mu     sync.Mutex
	slots  []atomic.Pointer[sock]
	free   []uint32
	next   uint32
	closed bool
}

// eventSlot returns entry i of the service's event ring.
func (p *Process) eventSlot(i uint32) *uint32 {
	return (*uint32)(unsafe.Pointer(&p.bytes(abi.EventAddr+uint64(i)*4, 4)[0]))
}

// post appends an entry to the event ring and wakes a waiting thread. Any
// goroutine may call it, including the network's own.
func (p *Process) post(h uint32, ev Events) {
	p.evMu.Lock()
	n := p.evHead.Load()
	atomic.StoreUint32(p.eventSlot(n%abi.EventSlots), h<<abi.EventShift|uint32(ev))
	// The entry before the count: the service reads up to the count.
	atomic.StoreUint64(p.info(abi.InfoEventHead), uint64(n+1))
	p.evHead.Store(n + 1)
	p.evMu.Unlock()
	p.events.Add(1)
	p.wakeOne()
}

// wakeOne ends the wait of one thread, if any waits. A thread that is about
// to wait compares the count of events with what it has seen after it has
// announced itself, so either it sees the new count or this sees it waiting.
func (p *Process) wakeOne() {
	for i := range p.threads[:p.cfg.Threads] {
		if t := p.threads[i].Load(); t != nil && t.waiting.Load() {
			select {
			case t.wake <- struct{}{}:
				return
			default:
				// It has a wake-up coming already.
			}
		}
	}
}

// notify is what the network calls when the socket may have become ready.
func (k *sock) notify(ev Events) {
	if k.clear(ev) != 0 {
		k.p.post(k.h, ev&(abi.EventRead|abi.EventWrite))
	}
}

// clear takes the bits of ev out of what the service waits for and returns
// those that were set.
func (k *sock) clear(ev Events) Events {
	for {
		w := k.want.Load()
		hit := w & uint32(ev)
		if hit == 0 || k.want.CompareAndSwap(w, w&^hit) {
			return Events(hit)
		}
	}
}

// arm notes that the service waits for ev, after an attempt that could not
// proceed. It returns true if the socket became ready between the attempt
// and the note and no notification took the bit: the caller then tries
// again, because no event will come.
func (k *sock) arm(ev Events) (again bool) {
	k.want.Or(uint32(ev))
	return k.s.Ready()&ev != 0 && k.clear(ev) != 0
}

// again decides what follows an attempt that could not proceed: true to try
// once more, false to tell the service to wait for the event. A socket that
// keeps claiming to be ready without being so gets an event at once, so
// that the service asks again instead of waiting for ever.
func (k *sock) again(ev Events, try int) bool {
	if !k.arm(ev) {
		return false
	}
	if try < retries {
		return true
	}
	k.p.post(k.h, ev)
	return false
}

func (p *Process) sock(h uint64) *sock {
	if h >= uint64(len(p.socks.slots)) {
		return nil
	}
	return p.socks.slots[h].Load()
}

// reserve takes a free handle out of the table, or returns an error
// number. The handle refers to nothing until install fills it.
func (p *Process) reserve() (h uint32, e uint64) {
	t := &p.socks
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.closed:
		return 0, errno(abi.ErrBadHandle)
	case len(t.free) > 0:
		h = t.free[len(t.free)-1]
		t.free = t.free[:len(t.free)-1]
	case int(t.next) < len(t.slots):
		h = t.next
		t.next++
	default:
		return 0, errno(abi.ErrTooMany)
	}
	return h, 0
}

// unreserve gives back a handle that was reserved and not filled.
func (p *Process) unreserve(h uint32) {
	t := &p.socks
	t.mu.Lock()
	t.free = append(t.free, h)
	t.mu.Unlock()
}

// install makes s the socket of a reserved handle. If the service has
// ended meanwhile the socket is closed and nil returned.
func (p *Process) install(h uint32, s Socket, listener bool) *sock {
	t := &p.socks
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		s.Close()
		return nil
	}
	k := &sock{p: p, h: h, s: s, listener: listener}
	// Before the handle can be looked up: no call arms the socket until
	// then, so the first notifications find nothing to report.
	s.Notify(k.notify)
	t.slots[h].Store(k)
	t.mu.Unlock()
	p.sockets.Add(1)
	return k
}

// addSock gives s a handle. The socket is closed if there is none.
func (p *Process) addSock(s Socket, listener bool) (*sock, uint64) {
	h, e := p.reserve()
	if e != 0 {
		s.Close()
		return nil, e
	}
	k := p.install(h, s, listener)
	if k == nil {
		return nil, errno(abi.ErrBadHandle)
	}
	return k, 0
}

func (p *Process) closeSock(h uint64) uint64 {
	t := &p.socks
	t.mu.Lock()
	k := p.sock(h)
	if k == nil {
		t.mu.Unlock()
		return errno(abi.ErrBadHandle)
	}
	t.slots[h].Store(nil)
	t.free = append(t.free, uint32(h))
	t.mu.Unlock()
	k.s.Close()
	p.sockets.Add(-1)
	return 0
}

// closeSockets closes every socket and keeps new ones from appearing. After
// it returns the network makes no more notifications, so nothing writes to
// the service's memory on the network's behalf.
func (p *Process) closeSockets() {
	t := &p.socks
	t.mu.Lock()
	t.closed = true
	var all []*sock
	for i := range t.slots[:t.next] {
		if k := t.slots[i].Swap(nil); k != nil {
			all = append(all, k)
		}
	}
	t.mu.Unlock()
	for _, k := range all {
		k.s.Close()
	}
}

// errnoOf encodes a Socket's error as a system call's result.
func errnoOf(err error) uint64 {
	if e, ok := err.(Errno); ok && e > 0 && e < 4096 {
		return errno(uint64(e))
	}
	return errno(abi.ErrIO)
}

// putAddrs writes a socket's addresses in the form of abi.SockAddrs.
func putAddrs(buf []byte, s Socket) {
	local, remote := s.Addrs()
	put := func(b []byte, a netip.AddrPort) {
		if a.Addr().Is4() {
			ip := a.Addr().As4()
			copy(b, ip[:])
		}
		binary.LittleEndian.PutUint16(b[4:], a.Port())
	}
	clear(buf[:abi.SockAddrs])
	put(buf, local)
	put(buf[8:], remote)
}

// socketCall carries out the socket system calls.
func (p *Process) socketCall(nr, a, b, c uint64) uint64 {
	if p.cfg.Network == nil {
		return errno(abi.ErrNetDown)
	}
	switch nr {
	case abi.SysListen:
		if a == 0 || a > 0xffff || !slices.Contains(p.cfg.Listen, uint16(a)) {
			return errno(abi.ErrAccess)
		}
		s, err := p.cfg.Network.Listen(uint16(a))
		if err != nil {
			return errnoOf(err)
		}
		k, e := p.addSock(s, true)
		if k == nil {
			return e
		}
		return uint64(k.h)

	case abi.SysDial:
		if a > 0xffffffff || b == 0 || b > 0xffff {
			return errno(abi.ErrInvalid)
		}
		to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(a), byte(a >> 8), byte(a >> 16), byte(a >> 24)}), uint16(b))
		// Whatever the kernel's application allows, never the machine
		// itself or the link's own services (see reachable).
		if p.cfg.Dial == nil || !reachable(to.Addr()) || !p.cfg.Dial(to) {
			return errno(abi.ErrAccess)
		}
		s, err := p.cfg.Network.Dial(to)
		if err != nil {
			return errnoOf(err)
		}
		k, e := p.addSock(s, false)
		if k == nil {
			return e
		}
		return uint64(k.h)

	case abi.SysDialName:
		return p.dialName(a, b, c)
	}

	k := p.sock(a)
	if k == nil {
		return errno(abi.ErrBadHandle)
	}
	switch nr {
	case abi.SysAccept:
		var addrs []byte
		if b != 0 {
			// Before a connection is taken that could then not be
			// reported.
			var ok bool
			if addrs, ok = p.userBuffer(b, abi.SockAddrs); !ok {
				return errno(abi.ErrFault)
			}
		}
		if !k.listener {
			return errno(abi.ErrInvalid)
		}
		k.rmu.Lock()
		defer k.rmu.Unlock()
		// The handle first: a connection taken from the listener
		// that then gets none would have to be dropped, and a server
		// that tries again at its limit would drop one client after
		// the other.
		h, e := p.reserve()
		if e != 0 {
			return e
		}
		for try := 0; ; try++ {
			s, err := k.s.Accept()
			if err == nil {
				nk := p.install(h, s, false)
				if nk == nil {
					return errno(abi.ErrBadHandle)
				}
				if addrs != nil {
					putAddrs(addrs, s)
				}
				return uint64(nk.h)
			}
			if err != ErrWouldBlock {
				p.unreserve(h)
				return errnoOf(err)
			}
			if !k.again(abi.EventRead, try) {
				p.unreserve(h)
				return errno(abi.ErrAgain)
			}
		}

	case abi.SysRecv:
		buf, ok := p.userBuffer(b, min(c, abi.MaxIO))
		switch {
		case k.listener || c == 0:
			return errno(abi.ErrInvalid)
		case !ok:
			return errno(abi.ErrFault)
		}
		k.rmu.Lock()
		defer k.rmu.Unlock()
		for try := 0; ; try++ {
			n, err := k.s.Read(buf)
			if err == nil {
				return uint64(n)
			}
			if err != ErrWouldBlock {
				return errnoOf(err)
			}
			if !k.again(abi.EventRead, try) {
				return errno(abi.ErrAgain)
			}
		}

	case abi.SysSend:
		// The service can change the bytes while the network copies
		// them. It then sends what it deserves; the kernel does not
		// interpret them.
		buf, ok := p.userBytes(b, min(c, abi.MaxIO))
		switch {
		case k.listener || c == 0:
			return errno(abi.ErrInvalid)
		case !ok:
			return errno(abi.ErrFault)
		}
		k.wmu.Lock()
		defer k.wmu.Unlock()
		for try := 0; ; try++ {
			n, err := k.s.Write(buf)
			if err == nil && n > 0 {
				return uint64(n)
			}
			if err != nil && err != ErrWouldBlock {
				return errnoOf(err)
			}
			if !k.again(abi.EventWrite, try) {
				return errno(abi.ErrAgain)
			}
		}

	case abi.SysShutdown:
		if k.listener || b&^(abi.ShutRead|abi.ShutWrite) != 0 || b == 0 {
			return errno(abi.ErrInvalid)
		}
		if err := k.s.Shutdown(b&abi.ShutRead != 0, b&abi.ShutWrite != 0); err != nil {
			return errnoOf(err)
		}
		return 0

	case abi.SysClose:
		return p.closeSock(a)

	case abi.SysSockAddrs:
		buf, ok := p.userBuffer(b, abi.SockAddrs)
		if !ok {
			return errno(abi.ErrFault)
		}
		putAddrs(buf, k.s)
		return 0

	case abi.SysSockPeer:
		ps, ok := k.s.(PeerSocket)
		if !ok {
			return errno(abi.ErrNotConn)
		}
		service, protocol, cert, ok := ps.Peer()
		if !ok {
			return errno(abi.ErrNotConn)
		}
		need := uint64(8 + len(service) + len(protocol) + len(cert))
		if len(service) > 0xffff || len(protocol) > 0xffff || need > abi.MaxPeer {
			return errno(abi.ErrIO)
		}
		if c < need {
			return need
		}
		buf, ok := p.userBuffer(b, need)
		if !ok {
			return errno(abi.ErrFault)
		}
		binary.LittleEndian.PutUint16(buf, uint16(len(service)))
		binary.LittleEndian.PutUint16(buf[2:], uint16(len(protocol)))
		binary.LittleEndian.PutUint32(buf[4:], uint32(len(cert)))
		n := 8 + copy(buf[8:], service)
		n += copy(buf[n:], protocol)
		copy(buf[n:], cert)
		return need

	case abi.SysSockError:
		for try := 0; ; try++ {
			err := k.s.Err()
			if err == nil {
				return 0
			}
			if err != ErrWouldBlock {
				return errnoOf(err)
			}
			if !k.again(abi.EventWrite, try) {
				return errno(abi.ErrAgain)
			}
		}
	}
	return errno(abi.ErrNoSys)
}

// retries bounds how often a call tries again at once when the socket claims
// to be ready and then is not.
const retries = 3
