// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package tlsnet

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ninjacato/tamago-ec2/proc"
	"github.com/ninjacato/tamago-ec2/proc/login"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

// Connection states.
const (
	stateHandshake = iota // being connected or in the handshake
	stateOpen
	stateFailed // the connection attempt or the handshake failed
	stateClosed // the service closed it
)

// conn is a TLS connection as the service sees it: a socket that carries
// the plain bytes.
//
// After the handshake nothing here blocks and no goroutine belongs to the
// connection. A Read decrypts in the caller's context what the network has;
// a Write encrypts and hands the result to the network. Only when the
// network cannot take all of it does a goroutine appear, which passes on
// the rest when the network has room again and then ends.
type conn struct {
	n     *Network
	lower proc.Socket
	tc    *tls.Conn
	raw   rawConn

	state  atomic.Uint32
	err    error // why the state is stateFailed; set before the state
	notify atomic.Pointer[func(proc.Events)]

	// publicCA: the peer proved a host name to a certificate authority
	// and has no service name.
	publicCA bool

	// What the service sends passes through filter while filtering is
	// set (package proc/login). fmu guards filter and inject, the bytes
	// to hand to the service ahead of what the peer sent. held keeps
	// the peer's bytes back.
	fmu       sync.Mutex
	filter    login.Filter
	inject    []byte
	filtering atomic.Bool
	injected  atomic.Bool
	held      atomic.Bool
	// refused: the filter refused what the service sent; the
	// connection is over for both directions.
	refused atomic.Bool

	// What the kernel established about the peer, set before stateOpen.
	peerService string
	peerCert    []byte
	protocol    string

	// mu guards the encrypted bytes that wait for the network.
	mu       sync.Mutex
	pending  []byte
	off      int
	flushing bool // a goroutine is passing pending on
	// wshut: the service has finished sending; the network is told when
	// pending is empty.
	wshut bool
	// broken: the network refused bytes; what waited is lost.
	broken    bool
	closeOnce sync.Once
}

func newConn(n *Network, lower proc.Socket) *conn {
	c := &conn{n: n, lower: lower}
	c.raw.c = c
	c.raw.sig = make(chan struct{}, 1)
	c.raw.gone = make(chan struct{})
	c.raw.blocking.Store(true)
	lower.Notify(c.lowerEvent)
	return c
}

// lowerEvent is what the network calls about the connection underneath. It
// runs with the network's locks held: it takes none of its own and does not
// call the socket.
func (c *conn) lowerEvent(ev proc.Events) {
	select {
	case c.raw.sig <- struct{}{}:
	default:
	}
	if c.state.Load() != stateOpen {
		return
	}
	// Sending is worth trying again when the bytes that waited are
	// gone, which the goroutine that passes them on reports. An error
	// on the connection concerns both directions.
	if f := c.notify.Load(); f != nil {
		(*f)(ev & abi.EventRead)
	}
}

func (c *conn) event(ev proc.Events) {
	if f := c.notify.Load(); f != nil {
		(*f)(ev)
	}
}

// handshake runs the TLS handshake, blocking, and notes who the peer is.
func (c *conn) handshake(ctx context.Context) error {
	if err := c.tc.HandshakeContext(ctx); err != nil {
		if c.raw.timedOut.Load() {
			return errTimeout
		}
		return err
	}
	cs := c.tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return errors.New("tlsnet: no peer certificate after the handshake")
	}
	if c.publicCA {
		c.peerCert = cs.PeerCertificates[0].Raw
		c.protocol = cs.NegotiatedProtocol
		return nil
	}
	service, ok := c.n.cfg.Registry.Service(cs.PeerCertificates[0].PublicKey)
	if !ok {
		return errors.New("tlsnet: the peer's key is not in the registry")
	}
	c.peerService = service
	c.peerCert = cs.PeerCertificates[0].Raw
	c.protocol = cs.NegotiatedProtocol
	return nil
}

// open ends the handshake phase: from here on nothing blocks.
func (c *conn) open() {
	c.raw.blocking.Store(false)
	if !c.state.CompareAndSwap(stateHandshake, stateOpen) {
		return // closed meanwhile
	}
	c.kick()
	c.event(abi.EventRead | abi.EventWrite)
}

func (c *conn) fail(err error) {
	c.err = err
	if c.state.CompareAndSwap(stateHandshake, stateFailed) {
		c.closeLower()
		c.event(abi.EventRead | abi.EventWrite)
	}
}

func (c *conn) closeLower() {
	c.closeOnce.Do(func() {
		close(c.raw.gone)
		c.lower.Close()
	})
}

func (c *conn) Notify(f func(proc.Events)) { c.notify.Store(&f) }

func (c *conn) Ready() proc.Events {
	switch c.state.Load() {
	case stateHandshake:
		return 0
	case stateOpen:
		if c.refused.Load() {
			return abi.EventRead | abi.EventWrite
		}
		ev := c.lower.Ready() & abi.EventRead
		if c.held.Load() {
			ev = 0
		}
		if c.injected.Load() {
			ev |= abi.EventRead
		}
		c.mu.Lock()
		if len(c.pending)-c.off < sendLimit {
			ev |= abi.EventWrite
		}
		c.mu.Unlock()
		return ev
	}
	return abi.EventRead | abi.EventWrite
}

func (c *conn) Accept() (proc.Socket, error) { return nil, proc.Errno(abi.ErrInvalid) }

// unusable returns the error for a connection that is not open.
func (c *conn) unusable() error {
	switch c.state.Load() {
	case stateHandshake:
		return proc.ErrWouldBlock
	case stateFailed:
		return c.err
	}
	return proc.Errno(abi.ErrBadHandle)
}

func (c *conn) Read(p []byte) (int, error) {
	if c.state.Load() != stateOpen {
		return 0, c.unusable()
	}
	if c.refused.Load() {
		return 0, proc.Errno(abi.ErrConnReset)
	}
	if c.filtering.Load() || c.injected.Load() {
		c.fmu.Lock()
		n := copy(p, c.inject)
		c.inject = c.inject[n:]
		if len(c.inject) == 0 {
			c.inject = nil
			c.injected.Store(false)
		}
		held := c.held.Load()
		c.fmu.Unlock()
		if n > 0 {
			return n, nil
		}
		if held {
			return 0, proc.ErrWouldBlock
		}
	}
	n, err := c.tc.Read(p)
	// Reading can make TLS answer, with a key update for one.
	c.kick()
	if n > 0 {
		return n, nil
	}
	switch {
	case err == nil:
		return 0, proc.ErrWouldBlock
	case errors.Is(err, errWouldBlock):
		return 0, proc.ErrWouldBlock
	case errors.Is(err, io.EOF):
		return 0, nil
	}
	return 0, lowerErrno(err)
}

func (c *conn) Write(p []byte) (int, error) {
	if c.state.Load() != stateOpen {
		return 0, c.unusable()
	}
	c.mu.Lock()
	full := len(c.pending)-c.off >= sendLimit
	shut, broken := c.wshut, c.broken
	c.mu.Unlock()
	switch {
	case broken:
		return 0, proc.Errno(abi.ErrConnReset)
	case shut:
		return 0, proc.Errno(abi.ErrPipe)
	}
	if full {
		return 0, proc.ErrWouldBlock
	}
	if len(p) > maxPlain {
		p = p[:maxPlain]
	}
	if c.filtering.Load() {
		if n, err, done := c.writeFiltered(p); done {
			return n, err
		}
	}
	n, err := c.tc.Write(p)
	c.kick()
	if err != nil && n == 0 {
		return 0, lowerErrno(err)
	}
	return n, nil
}

// setFilter installs the filter a log-in returned, before the connection
// is opened.
func (c *conn) setFilter(f login.Filter) {
	if f == nil || f.Done() {
		return
	}
	c.filter = f
	c.held.Store(f.Hold())
	c.filtering.Store(true)
}

// writeFiltered passes what the service wrote through the filter. done is
// false when the filter has gone meanwhile and the bytes are still to be
// written.
func (c *conn) writeFiltered(p []byte) (n int, err error, done bool) {
	c.fmu.Lock()
	defer c.fmu.Unlock()
	if c.filter == nil {
		return 0, nil, false
	}
	forward, reply, err := c.filter.Outbound(p)
	if err != nil {
		// The connection is of no more use: what the service sent
		// is not what may be sent here.
		c.n.logf("tlsnet: %v", err)
		c.mu.Lock()
		c.broken = true
		c.mu.Unlock()
		c.lower.Shutdown(true, true)
		c.refused.Store(true)
		c.event(abi.EventRead | abi.EventWrite)
		if errors.Is(err, login.ErrDenied) {
			c.n.Denied.Add(1)
			return 0, proc.Errno(abi.ErrAccess), true
		}
		return 0, proc.Errno(abi.ErrConnReset), true
	}
	wake := len(reply) > 0
	if wake {
		c.inject = append(c.inject, reply...)
		c.injected.Store(true)
	}
	if held := c.filter.Hold(); held != c.held.Load() {
		c.held.Store(held)
		wake = true
	}
	if c.filter.Done() {
		c.filter = nil
		c.filtering.Store(false)
	}
	// In the order of the service's writes: still under the lock.
	if len(forward) > 0 {
		if _, err := c.tc.Write(forward); err != nil {
			return 0, lowerErrno(err), true
		}
		c.kick()
	}
	if wake {
		c.event(abi.EventRead)
	}
	return len(p), nil, true
}

// lowerErrno turns an error of the TLS layer into what the service sees.
func lowerErrno(err error) error {
	var e proc.Errno
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, errClosed) {
		return proc.Errno(abi.ErrBadHandle)
	}
	// A broken record, an alert from the peer: the connection is of no
	// more use.
	return proc.Errno(abi.ErrConnReset)
}

// kick passes waiting encrypted bytes to the network, and leaves the rest
// to a goroutine if the network does not take them all.
func (c *conn) kick() {
	c.mu.Lock()
	drained := c.flushLocked()
	start := !drained && !c.flushing
	if start {
		c.flushing = true
	}
	c.mu.Unlock()
	if start {
		go c.flusher(nil)
	}
}

// flushLocked writes what it can of pending and reports whether nothing is
// left. When nothing is left and the service has finished sending, the
// network is told.
func (c *conn) flushLocked() bool {
	for c.off < len(c.pending) {
		n, err := c.lower.Write(c.pending[c.off:])
		if err != nil && err != proc.ErrWouldBlock {
			// The connection is gone.
			c.broken = true
			c.off = len(c.pending)
			break
		}
		if n == 0 {
			if c.off > 1<<20 {
				c.pending = append(c.pending[:0], c.pending[c.off:]...)
				c.off = 0
			}
			return false
		}
		c.off += n
	}
	c.pending, c.off = c.pending[:0], 0
	if cap(c.pending) > 1<<20 {
		c.pending = nil
	}
	if c.wshut {
		c.lower.Shutdown(false, true)
	}
	return true
}

// flusher passes pending on as the network takes it. until, if not nil,
// ends the attempt.
func (c *conn) flusher(until <-chan time.Time) {
	for {
		select {
		case <-c.raw.sig:
		case <-c.raw.gone:
			return
		case <-until:
			c.closeLower()
			return
		}
		c.mu.Lock()
		drained := c.flushLocked()
		if drained {
			c.flushing = false
		}
		c.mu.Unlock()
		if drained {
			if c.state.Load() == stateClosed {
				c.closeLower()
			} else {
				c.event(abi.EventWrite)
			}
			return
		}
	}
}

func (c *conn) Shutdown(read, write bool) error {
	if c.state.Load() != stateOpen {
		if err := c.unusable(); err != proc.ErrWouldBlock {
			return err
		}
		return proc.Errno(abi.ErrNotConn)
	}
	if write {
		c.mu.Lock()
		already := c.wshut
		c.mu.Unlock()
		if !already {
			// The peer learns from TLS itself that no more
			// follows, then from the connection.
			c.tc.CloseWrite()
			c.mu.Lock()
			c.wshut = true
			c.mu.Unlock()
			c.kick()
		}
	}
	if read {
		return c.lower.Shutdown(true, false)
	}
	return nil
}

func (c *conn) Err() error {
	switch c.state.Load() {
	case stateHandshake:
		return proc.ErrWouldBlock
	case stateFailed:
		return c.err
	case stateOpen:
		return c.lower.Err()
	}
	return proc.Errno(abi.ErrBadHandle)
}

func (c *conn) Addrs() (local, remote netip.AddrPort) { return c.lower.Addrs() }

// Peer implements proc.PeerSocket.
func (c *conn) Peer() (service, protocol string, certificate []byte, ok bool) {
	if c.state.Load() != stateOpen {
		return "", "", nil, false
	}
	return c.peerService, c.protocol, c.peerCert, true
}

func (c *conn) Close() {
	c.notify.Store(nil)
	switch c.state.Swap(stateClosed) {
	case stateOpen:
		// Tell the peer, and give what the service wrote a chance
		// to leave.
		c.raw.closing.Store(true)
		c.tc.Close()
		c.mu.Lock()
		drained := c.flushLocked()
		start := !drained && !c.flushing
		if start {
			c.flushing = true
		}
		c.mu.Unlock()
		switch {
		case drained:
			c.closeLower()
		case start:
			go c.flusher(time.After(lingerTime))
		default:
			// The goroutine that is at it closes when it is
			// done; this bounds it.
			time.AfterFunc(lingerTime, c.closeLower)
		}
	case stateClosed:
	default:
		// A handshake under way ends with an error when its
		// connection goes.
		c.closeLower()
	}
}

var (
	errWouldBlock = wouldBlock{}
	errTimeout    = errors.New("tlsnet: the handshake took too long")
	errClosed     = errors.New("tlsnet: the connection was closed")
)

// wouldBlock is the error crypto/tls gets when the network has nothing. It
// is temporary, so crypto/tls keeps the connection and the part of a record
// it has read, and the next Read goes on from there.
type wouldBlock struct{}

func (wouldBlock) Error() string   { return "tlsnet: would block" }
func (wouldBlock) Timeout() bool   { return true }
func (wouldBlock) Temporary() bool { return true }

// rawConn is the connection underneath as crypto/tls sees it. During the
// handshake its Read and Write block; afterwards Read returns errWouldBlock
// when the network has nothing, and Write only queues.
type rawConn struct {
	c        *conn
	blocking atomic.Bool
	closing  atomic.Bool
	timedOut atomic.Bool
	sig      chan struct{} // the network reported something
	gone     chan struct{} // the connection underneath was closed
	deadline time.Time     // of the handshake phase
}

// wait blocks until the network reports something. It returns false at the
// deadline or when the connection is gone.
func (r *rawConn) wait() bool {
	d := time.Until(r.deadline)
	if d <= 0 {
		r.timedOut.Store(true)
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-r.sig:
		return true
	case <-r.gone:
		return false
	case <-t.C:
		r.timedOut.Store(true)
		return false
	}
}

// cause replaces the error of a read or write that ended at the deadline.
func (r *rawConn) cause(err error) error {
	if r.timedOut.Load() {
		return errTimeout
	}
	return err
}

func (r *rawConn) failure() error {
	if r.timedOut.Load() {
		return errTimeout
	}
	return errClosed
}

func (r *rawConn) Read(p []byte) (int, error) {
	for {
		n, err := r.c.lower.Read(p)
		switch {
		case err == nil && n > 0:
			return n, nil
		case err == nil:
			return 0, io.EOF
		case err != proc.ErrWouldBlock:
			return 0, err
		case !r.blocking.Load():
			return 0, errWouldBlock
		case !r.wait():
			return 0, r.failure()
		}
	}
}

func (r *rawConn) Write(p []byte) (int, error) {
	c := r.c
	total := len(p)
	c.mu.Lock()
	if c.off == len(c.pending) && !c.broken {
		// Nothing waits: straight to the network, without a copy.
		// What it does not take waits.
		n, err := c.lower.Write(p)
		if err != nil && err != proc.ErrWouldBlock {
			c.broken = true
			n = len(p)
		}
		p = p[n:]
	}
	c.pending = append(c.pending, p...)
	c.mu.Unlock()
	if !r.blocking.Load() {
		// The caller passes on what waits (conn.kick).
		return total, nil
	}
	for {
		c.mu.Lock()
		drained := c.flushLocked()
		c.mu.Unlock()
		if drained {
			return total, nil
		}
		if !r.wait() {
			return 0, r.failure()
		}
	}
}

// Close is what crypto/tls calls when a handshake is abandoned and at the
// end of tls.Conn.Close. The connection underneath is closed by conn, which
// may still have bytes to send.
func (r *rawConn) Close() error {
	if !r.closing.Load() {
		r.c.closeLower()
	}
	return nil
}

func (r *rawConn) LocalAddr() net.Addr {
	local, _ := r.c.lower.Addrs()
	return net.TCPAddrFromAddrPort(local)
}

func (r *rawConn) RemoteAddr() net.Addr {
	_, remote := r.c.lower.Addrs()
	return net.TCPAddrFromAddrPort(remote)
}

// Deadlines are the handshake's own; crypto/tls sets one when it closes.
func (r *rawConn) SetDeadline(time.Time) error      { return nil }
func (r *rawConn) SetReadDeadline(time.Time) error  { return nil }
func (r *rawConn) SetWriteDeadline(time.Time) error { return nil }
