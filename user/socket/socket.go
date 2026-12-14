// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package socket gives a service at ring 3 its network: importing it makes
// Go's net package work on the kernel's socket system calls.
//
//	import _ "github.com/ninjacato/tamago-ec2/user/socket"
//
// net.Listen, net.Dial and everything built on them (net/http, gRPC) then
// work for TCP over IPv4. The kernel decides which ports the service may
// listen on and where it may connect to.
//
// A service has no UDP and so cannot resolve names itself: net.Dial takes
// addresses only. DialContext of this package also takes host names, which
// the kernel resolves. Hand it to whatever dials by name (grpc's
// WithContextDialer, http.Transport's DialContext, a database driver's
// dial function).
//
// The kernel's sockets never block. A goroutine that cannot proceed parks
// until the kernel reports, in the event ring it shares with the service,
// that trying again is worthwhile. The ring is read by whichever goroutine
// is about to park and by threads that have nothing to run; a program
// whose goroutines all compute without ever blocking keeps its sockets
// waiting.
package socket

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/ninjacato/tamago-ec2/user"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

func init() {
	user.SetPoller(poll)
	net.SocketFunc = socketFunc
}

// maxHandles bounds the handles this package can track. The kernel gives
// out the lowest free ones and allows a service far fewer sockets.
const maxHandles = 1 << 16

// topHandle is the highest handle seen so far.
var topHandle atomic.Int64

// fd is a socket: a connection or a listener.
type fd struct {
	h int

	// A token in rd or wr means: the kernel reported that reading
	// (accepting) or writing is worth another try.
	rd, wr chan struct{}

	// One reader and one writer at a time.
	rmu, wmu sync.Mutex
	rdl, wrl deadline

	// The kernel may give a handle out again as soon as it is closed,
	// so the close waits until no call uses the handle any more.
	mu      sync.Mutex
	refs    int
	closing bool
	closed  chan struct{}

	local, remote *net.TCPAddr
}

var (
	fds [maxHandles]atomic.Pointer[fd]
	// pollLock guards tail, the number of ring entries read so far.
	pollLock atomic.Uint32
	tail     atomic.Uint32
)

func ringEntry(i uint32) uint32 {
	return atomic.LoadUint32((*uint32)(unsafe.Pointer(uintptr(abi.EventAddr) + uintptr(i%abi.EventSlots)*4)))
}

func token(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// poll passes the kernel's new events on to the goroutines that wait for
// them. It reports how far the ring has been read and whether any goroutine
// was told. It runs on goroutines and, from the idle hook, on the
// scheduler's stack, so it neither blocks nor allocates.
func poll() (seen uint32, woke bool) {
	if !pollLock.CompareAndSwap(0, 1) {
		// Another thread is at it. Its result is not known yet, so
		// claim nothing: a thread that goes to wait with an old count
		// comes straight back.
		return tail.Load(), false
	}
	head := uint32(user.Info(abi.InfoEventHead))
	t := tail.Load()
	first := t
	if head-t > abi.EventSlots {
		// The kernel has overwritten entries that were never read.
		// Let everyone try again.
		for i := range fds {
			if f := fds[i].Load(); f != nil {
				token(f.rd)
				token(f.wr)
				woke = true
			}
		}
		t, first = head, head
	}
	for ; t != head; t++ {
		e := ringEntry(t)
		h := e >> abi.EventShift
		if h >= maxHandles {
			continue
		}
		f := fds[h].Load()
		if f == nil {
			continue // closed meanwhile
		}
		if e&abi.EventRead != 0 {
			token(f.rd)
		}
		if e&abi.EventWrite != 0 {
			token(f.wr)
		}
		woke = true
	}
	if uint32(user.Info(abi.InfoEventHead))-first > abi.EventSlots {
		// The kernel overwrote entries while they were being read.
		// The next call takes the path above.
		t = first
	}
	tail.Store(t)
	pollLock.Store(0)
	return t, woke
}

// call makes a socket system call and splits the result into a value and
// an error number.
func call(nr, a, b, c uintptr) (int, syscall.Errno) {
	r := int(user.Syscall(nr, a, b, c))
	if r < 0 && r >= -4095 {
		return 0, syscall.Errno(-r)
	}
	return r, 0
}

func newFD(h int) (*fd, error) {
	if h >= maxHandles {
		call(abi.SysClose, uintptr(h), 0, 0)
		return nil, syscall.EMFILE
	}
	f := &fd{h: h, rd: make(chan struct{}, 1), wr: make(chan struct{}, 1), closed: make(chan struct{})}
	fds[h].Store(f)
	for {
		top := topHandle.Load()
		if int64(h) <= top || topHandle.CompareAndSwap(top, int64(h)) {
			break
		}
	}
	return f, nil
}

// use reserves the handle for one call. It fails once Close has been
// called.
func (f *fd) use() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closing {
		return net.ErrClosed
	}
	f.refs++
	return nil
}

func (f *fd) done() {
	f.mu.Lock()
	f.refs--
	last := f.closing && f.refs == 0
	f.mu.Unlock()
	if last {
		f.release()
	}
}

func (f *fd) release() {
	fds[f.h].CompareAndSwap(f, nil)
	call(abi.SysClose, uintptr(f.h), 0, 0)
}

// Close implements net.Conn and net.Listener. Calls that are waiting
// return net.ErrClosed.
func (f *fd) Close() error {
	f.mu.Lock()
	if f.closing {
		f.mu.Unlock()
		return net.ErrClosed
	}
	f.closing = true
	last := f.refs == 0
	f.mu.Unlock()
	close(f.closed)
	if last {
		f.release()
	}
	return nil
}

// wait parks the goroutine until the kernel reports on c, the deadline
// passes, the socket is closed or ctx is done.
func (f *fd) wait(c chan struct{}, d *deadline, ctx context.Context) error {
	// The report may be in the ring already, and nobody else may get
	// around to reading it soon.
	poll()
	select {
	case <-c:
		return nil
	default:
	}
	var done <-chan struct{}
	if ctx != nil {
		done = ctx.Done()
	}
	select {
	case <-c:
		return nil
	case <-f.closed:
		return net.ErrClosed
	case <-d.expired():
		return os.ErrDeadlineExceeded
	case <-done:
		return ctx.Err()
	}
}

// Read implements net.Conn.
func (f *fd) Read(p []byte) (int, error) {
	if err := f.use(); err != nil {
		return 0, err
	}
	defer f.done()
	if len(p) == 0 {
		return 0, nil
	}
	f.rmu.Lock()
	defer f.rmu.Unlock()
	for {
		if f.rdl.passed() {
			return 0, os.ErrDeadlineExceeded
		}
		n, e := call(abi.SysRecv, uintptr(f.h), uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)))
		switch {
		case e == 0 && n == 0:
			return 0, io.EOF
		case e == 0:
			return n, nil
		case e != syscall.EAGAIN:
			return 0, e
		}
		if err := f.wait(f.rd, &f.rdl, nil); err != nil {
			return 0, err
		}
	}
}

// Write implements net.Conn. It returns when all of p is queued for
// sending or an error occurs.
func (f *fd) Write(p []byte) (int, error) {
	if err := f.use(); err != nil {
		return 0, err
	}
	defer f.done()
	f.wmu.Lock()
	defer f.wmu.Unlock()
	sent := 0
	for sent < len(p) {
		if f.wrl.passed() {
			return sent, os.ErrDeadlineExceeded
		}
		rest := p[sent:]
		n, e := call(abi.SysSend, uintptr(f.h), uintptr(unsafe.Pointer(&rest[0])), uintptr(len(rest)))
		switch {
		case e == 0 && n > 0:
			sent += n
			continue
		case e != 0 && e != syscall.EAGAIN:
			return sent, e
		}
		if err := f.wait(f.wr, &f.wrl, nil); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// CloseRead and CloseWrite end one direction of the connection.
func (f *fd) CloseRead() error  { return f.shutdown(abi.ShutRead) }
func (f *fd) CloseWrite() error { return f.shutdown(abi.ShutWrite) }

func (f *fd) shutdown(how uintptr) error {
	if err := f.use(); err != nil {
		return err
	}
	defer f.done()
	if _, e := call(abi.SysShutdown, uintptr(f.h), how, 0); e != 0 {
		return e
	}
	return nil
}

func (f *fd) LocalAddr() net.Addr  { return f.local }
func (f *fd) RemoteAddr() net.Addr { return f.remote }

// Addr implements net.Listener.
func (f *fd) Addr() net.Addr { return f.local }

func (f *fd) SetDeadline(t time.Time) error {
	f.rdl.set(t)
	f.wrl.set(t)
	return nil
}

func (f *fd) SetReadDeadline(t time.Time) error {
	f.rdl.set(t)
	return nil
}

func (f *fd) SetWriteDeadline(t time.Time) error {
	f.wrl.set(t)
	return nil
}

// tcpAddrs decodes abi.SockAddrs.
func tcpAddrs(b *[abi.SockAddrs]byte) (local, remote *net.TCPAddr) {
	one := func(b []byte) *net.TCPAddr {
		return &net.TCPAddr{IP: net.IPv4(b[0], b[1], b[2], b[3]).To4(), Port: int(b[4]) | int(b[5])<<8}
	}
	return one(b[:8]), one(b[8:])
}

func (f *fd) loadAddrs() {
	var b [abi.SockAddrs]byte
	if _, e := call(abi.SysSockAddrs, uintptr(f.h), uintptr(unsafe.Pointer(&b)), 0); e == 0 {
		local, remote := tcpAddrs(&b)
		f.mu.Lock()
		f.local, f.remote = local, remote
		f.mu.Unlock()
	}
}

// listener is the net.Listener of a listening socket.
type listener struct{ *fd }

// Accept implements net.Listener.
func (l listener) Accept() (net.Conn, error) {
	f := l.fd
	if err := f.use(); err != nil {
		return nil, err
	}
	defer f.done()
	f.rmu.Lock()
	defer f.rmu.Unlock()
	// On the heap, so that the kernel may write to it whatever the
	// goroutine's stack does meanwhile.
	addrs := new([abi.SockAddrs]byte)
	for {
		if f.rdl.passed() {
			return nil, os.ErrDeadlineExceeded
		}
		h, e := call(abi.SysAccept, uintptr(f.h), uintptr(unsafe.Pointer(addrs)), 0)
		if e == 0 {
			c, err := newFD(h)
			if err != nil {
				return nil, err
			}
			c.mu.Lock()
			c.local, c.remote = tcpAddrs(addrs)
			c.mu.Unlock()
			return c, nil
		}
		if e != syscall.EAGAIN {
			return nil, e
		}
		if err := f.wait(f.rd, &f.rdl, nil); err != nil {
			return nil, err
		}
	}
}

// Listen opens a listening socket on the TCP port. net.Listen does the
// same.
func Listen(port int) (net.Listener, error) {
	h, e := call(abi.SysListen, uintptr(port), 0, 0)
	if e != 0 {
		return nil, e
	}
	f, err := newFD(h)
	if err != nil {
		return nil, err
	}
	f.loadAddrs()
	if f.local == nil {
		f.local = &net.TCPAddr{IP: net.IPv4zero.To4(), Port: port}
	}
	return listener{f}, nil
}

// Dial connects to an IPv4 address and TCP port. net.Dial does the same.
func Dial(ctx context.Context, ip net.IP, port int) (net.Conn, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("socket: only IPv4 addresses can be dialled")
	}
	addr := uintptr(ip4[0]) | uintptr(ip4[1])<<8 | uintptr(ip4[2])<<16 | uintptr(ip4[3])<<24
	h, e := call(abi.SysDial, addr, uintptr(port), 0)
	if e != 0 {
		return nil, e
	}
	return connect(ctx, h)
}

// DialContext connects to "host:port" over TCP. Unlike net.Dial it takes
// host names as well as addresses; the kernel resolves a name and connects
// to the first IPv4 address it has. The port must be a number.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	switch network {
	case "tcp", "tcp4":
	default:
		return fail(net.UnknownNetworkError(network))
	}
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(service)
	if err != nil || port <= 0 || port > 0xffff {
		return fail(&net.AddrError{Err: "the port must be a number", Addr: address})
	}
	var c net.Conn
	if ip := net.ParseIP(host); ip != nil {
		c, err = Dial(ctx, ip, port)
	} else if host == "" || len(host) > abi.MaxName {
		err = &net.AddrError{Err: "no host name, or too long a one", Addr: address}
	} else {
		name := []byte(host)
		h, e := call(abi.SysDialName, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)), uintptr(port))
		runtime.KeepAlive(name)
		if e != 0 {
			return fail(e)
		}
		c, err = connect(ctx, h)
		if err == syscall.Errno(abi.ErrNoName) {
			err = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
	}
	if err != nil {
		return fail(err)
	}
	return c, nil
}

// connect waits until the connection of a new socket is established.
func connect(ctx context.Context, h int) (net.Conn, error) {
	f, err := newFD(h)
	if err != nil {
		return nil, err
	}
	for {
		_, e := call(abi.SysSockError, uintptr(h), 0, 0)
		if e == 0 {
			break
		}
		var err error = e
		if e == syscall.EAGAIN {
			if err = f.wait(f.wr, nil, ctx); err == nil {
				continue
			}
		}
		f.Close()
		return nil, err
	}
	f.loadAddrs()
	return f, nil
}

// socketFunc is net.SocketFunc.
func socketFunc(ctx context.Context, network string, family, sotype int, laddr, raddr net.Addr) (any, error) {
	switch network {
	case "tcp", "tcp4":
	default:
		return nil, errors.New("socket: a service has TCP over IPv4 only; to dial a host by name use socket.DialContext")
	}
	if family != syscall.AF_INET || sotype != syscall.SOCK_STREAM {
		return nil, syscall.EAFNOSUPPORT
	}
	if raddr != nil {
		a, ok := raddr.(*net.TCPAddr)
		if !ok {
			return nil, syscall.EINVAL
		}
		return Dial(ctx, a.IP, a.Port)
	}
	a, ok := laddr.(*net.TCPAddr)
	if !ok {
		return nil, syscall.EINVAL
	}
	if len(a.IP) != 0 && !a.IP.IsUnspecified() {
		// Rather than listen on more than was asked for.
		return nil, errors.New("socket: a service listens on every address of the machine; listen on \":port\"")
	}
	return Listen(a.Port)
}

// deadline is the time limit of one direction of a socket.
type deadline struct {
	// armed is set while a limit is in force or has passed, so that
	// calls on sockets without limits, the usual case, do not take the
	// lock.
	armed atomic.Bool
	mu    sync.Mutex
	timer *time.Timer
	// over is closed when the limit passes. A goroutine that waits keeps
	// the channel it started with, so a limit moved further away must
	// keep the channel, and one that had passed must get a new one.
	over chan struct{}
	// gen counts calls of set, so that a timer that was replaced while
	// it was firing does nothing.
	gen uint64
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gen++
	gen := d.gen
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if d.over != nil {
		select {
		case <-d.over:
			d.over = nil
		default:
		}
	}
	if t.IsZero() {
		d.armed.Store(false)
		return
	}
	if d.over == nil {
		d.over = make(chan struct{})
	}
	d.armed.Store(true)
	over := d.over
	if wait := time.Until(t); wait <= 0 {
		close(over)
	} else {
		d.timer = time.AfterFunc(wait, func() {
			d.mu.Lock()
			if d.gen == gen {
				close(over)
			}
			d.mu.Unlock()
		})
	}
}

// expired returns the channel that is closed when the limit passes. There
// is one even without a limit: a goroutine that waits must notice a limit
// that is set, perhaps in the past, while it waits. net/http ends its
// background read that way.
func (d *deadline) expired() <-chan struct{} {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.over == nil {
		d.over = make(chan struct{})
	}
	return d.over
}

// passed reports whether the limit has passed. Without a limit it takes no
// lock.
func (d *deadline) passed() bool {
	if !d.armed.Load() {
		return false
	}
	select {
	case <-d.expired():
		return true
	default:
		return false
	}
}
