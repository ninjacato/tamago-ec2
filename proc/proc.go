// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package proc runs a Go program as a service at ring 3: it loads the
// program's image into memory set aside for it, builds page tables that
// hold nothing else, and represents each of the service's threads by one
// goroutine of the kernel, which enters ring 3 and handles what the thread
// asks for when it comes back.
//
// The service is built with package user; package user/abi describes the
// interface between the two.
package proc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ninjacato/tamago-ec2/ring3"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

const (
	pageSize  = 4096
	largePage = 2 << 20
	// maxThreads bounds the threads of one service, whatever the number
	// of CPUs.
	maxThreads = 64
)

// Memory is the physical memory of a service. The kernel must be able to
// reach it at the same addresses, and nothing else may use it.
type Memory struct {
	Addr uintptr
	Size uint64
}

// Config is what the kernel decides about a service.
type Config struct {
	// Threads is the number of threads the service may run. The service
	// sets GOMAXPROCS to it. It should be the number of CPUs.
	Threads int
	// Clock returns the two values that turn the time-stamp counter
	// into the kernel's time in nanoseconds: int64(float64(counter) *
	// mult) + offset.
	Clock func() (mult float64, offset int64)
	// Output receives what the service prints, usually a line at a
	// time. It must not keep the slice.
	Output func(text []byte)
	// AfterInterrupt, if not nil, runs on the goroutine of a thread
	// whose stay at ring 3 a device interrupt ended, and whenever a
	// thread has used a time slice. The kernel uses it to pass on what
	// its interrupt handlers could only note down.
	AfterInterrupt func()
}

// Fault describes the CPU exception that ended a service.
type Fault struct {
	Vector uint64
	Error  uint64
	Addr   uint64 // faulting address of a page fault
	RIP    uint64
	RSP    uint64
	Thread int
}

func (f *Fault) String() string {
	return fmt.Sprintf("exception %d (error %#x) at rip %#x, rsp %#x, address %#x, thread %d",
		f.Vector, f.Error, f.RIP, f.RSP, f.Addr, f.Thread)
}

// Exit says how a service ended.
type Exit struct {
	// Code is the value the service passed to its exit call. A Go
	// program that panics exits with 2.
	Code int
	// Fault is set if a CPU exception ended the service instead.
	Fault *Fault
}

// Process is a service at ring 3.
type Process struct {
	mem   Memory
	cfg   Config
	space *ring3.Space
	entry uint64

	// writable lists the parts of the service's memory that the
	// service itself may write, as address ranges.
	writable [][2]uint64

	threads [maxThreads]atomic.Pointer[thread]
	live    atomic.Int32 // threads that have not ended
	running sync.WaitGroup

	// ended is closed when the service is over; exit says how.
	ended    chan struct{}
	endOnce  sync.Once
	dead     atomic.Bool
	exit     Exit
	outMu    sync.Mutex
	outBuf   []byte
	syscalls atomic.Uint64
	stays    atomic.Uint64
}

// thread is one thread of a service and the state of the goroutine that
// stands for it.
type thread struct {
	p    *Process
	id   int
	regs ring3.Regs
	fp   ring3.FPState
	// wake holds at most one wake-up that the thread has not yet
	// consumed by waiting.
	wake  chan struct{}
	timer *time.Timer
	// For Dump only.
	waiting atomic.Bool
	calls   atomic.Uint64
}

// Start loads the ELF file into mem, which it clears first, and starts the
// service's first thread at the file's entry point. The file must be linked
// to run at abi.TextAddr.
func Start(file []byte, mem Memory, cfg Config) (*Process, error) {
	if mem.Addr%largePage != 0 || mem.Size%largePage != 0 || mem.Size < 16<<20 {
		return nil, fmt.Errorf("proc: memory %#x+%#x is not a multiple of 2 MiB or too small", mem.Addr, mem.Size)
	}
	if abi.Base+mem.Size > 1<<40 {
		return nil, errors.New("proc: memory is larger than the service's runtime can address")
	}
	if cfg.Threads < 1 || cfg.Clock == nil {
		return nil, errors.New("proc: incomplete configuration")
	}
	if cfg.Threads > maxThreads {
		cfg.Threads = maxThreads
	}
	img, err := parseELF(file)
	if err != nil {
		return nil, err
	}
	p := &Process{mem: mem, cfg: cfg, entry: img.entry, ended: make(chan struct{})}
	// Nothing can interrupt a clear, so it is done in pieces: other
	// goroutines, and a collection that wants to stop them all, get
	// their turn in between.
	const piece = 4 << 20
	for off := uint64(0); off < mem.Size; off += piece {
		clear(p.bytes(abi.Base+off, min(piece, mem.Size-off)))
		runtime.Gosched()
	}
	if p.space, err = ring3.NewSpace(); err != nil {
		return nil, err
	}
	if err := p.load(img); err != nil {
		return nil, err
	}
	p.SetClock(cfg.Clock())
	*p.info(abi.InfoRAMStart) = abi.Base
	*p.info(abi.InfoRAMSize) = mem.Size
	*p.info(abi.InfoThreads) = uint64(cfg.Threads)
	*p.info(abi.InfoMagicOff) = abi.InfoMagic

	if !p.startThread(img.entry, 0, 0, 0) {
		return nil, errors.New("proc: cannot start the first thread")
	}
	return p, nil
}

// bytes returns the kernel's view of n bytes of the service's memory at
// address va. The caller has checked the range.
func (p *Process) bytes(va, n uint64) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p.mem.Addr+uintptr(va-abi.Base))), n)
}

// userBytes returns the kernel's view of a buffer the service named, for
// reading, or false if any part of it lies outside the service's memory.
// The memory is always present, so reading it cannot fault; the service can
// change it at any time, so the kernel copies what it wants to interpret.
func (p *Process) userBytes(va, n uint64) ([]byte, bool) {
	if va < abi.Base || n > p.mem.Size || va-abi.Base > p.mem.Size-n {
		return nil, false
	}
	return p.bytes(va, n), true
}

// userBuffer is userBytes for a buffer the kernel writes to. The kernel's
// own mapping of the memory lets it write anywhere, so the service's
// permissions are checked here: the buffer must lie in memory the service
// could write itself, not in its code, its constants or the information
// page.
func (p *Process) userBuffer(va, n uint64) ([]byte, bool) {
	if va+n < va {
		return nil, false
	}
	for _, w := range p.writable {
		if va >= w[0] && va+n <= w[1] {
			return p.bytes(va, n), true
		}
	}
	return nil, false
}

func (p *Process) info(offset uint64) *uint64 {
	return (*uint64)(unsafe.Pointer(&p.bytes(abi.InfoAddr+offset, 8)[0]))
}

// SetClock publishes new clock values to the service. Call it when the
// kernel's own clock is set.
func (p *Process) SetClock(mult float64, offset int64) {
	atomic.StoreUint64(p.info(abi.InfoTimeMult), math.Float64bits(mult))
	atomic.StoreUint64(p.info(abi.InfoTimeOffset), uint64(offset))
}

// load copies the image into the service's memory and maps the memory: each
// part of the image as its header says, the information page read-only, and
// everything above the image as data for the runtime's heap and stacks. The
// first page and the gaps between the parts stay unmapped.
func (p *Process) load(img *image) error {
	end := abi.Base + p.mem.Size
	phys := func(va uint64) uint64 { return uint64(p.mem.Addr) + (va - abi.Base) }
	var top uint64 = abi.InfoAddr + pageSize
	for i, s := range img.segments {
		lo := s.addr &^ (pageSize - 1)
		hi := (s.addr + s.size + pageSize - 1) &^ (pageSize - 1)
		if lo < top || hi > end || hi < lo {
			return fmt.Errorf("proc: image segment %d (%#x to %#x) is outside the service's memory or out of order", i, lo, hi)
		}
		if s.write && s.exec {
			return fmt.Errorf("proc: image segment %d is both writable and executable", i)
		}
		copy(p.bytes(s.addr, s.size), s.data)
		perm := ring3.PermUser
		if s.write {
			perm |= ring3.PermWrite
			p.writable = append(p.writable, [2]uint64{lo, hi})
		}
		if s.exec {
			perm |= ring3.PermExec
		}
		if err := p.space.Map(lo, phys(lo), hi-lo, perm); err != nil {
			return err
		}
		top = hi
	}
	if img.entry < abi.Base || img.entry >= top {
		return fmt.Errorf("proc: entry point %#x is outside the image", img.entry)
	}
	if err := p.space.Map(abi.InfoAddr, phys(abi.InfoAddr), pageSize, ring3.PermUser); err != nil {
		return err
	}
	if end-top < 8<<20 {
		return errors.New("proc: the image leaves no room for heap and stacks")
	}
	p.writable = append(p.writable, [2]uint64{top, end})
	return p.space.Map(top, phys(top), end-top, ring3.PermUser|ring3.PermWrite)
}

// startThread starts a thread at entry with three arguments in registers.
func (p *Process) startThread(entry, a, b, c uint64) bool {
	for {
		n := p.live.Load()
		if int(n) >= p.cfg.Threads {
			return false
		}
		if p.live.CompareAndSwap(n, n+1) {
			break
		}
	}
	t := &thread{p: p, wake: make(chan struct{}, 1)}
	t.regs.Thread(&t.fp)
	t.regs.RIP = entry
	t.regs.RDI, t.regs.RSI, t.regs.RDX = a, b, c
	t.timer = time.NewTimer(time.Hour)
	t.timer.Stop()
	for i := range p.threads {
		if p.threads[i].CompareAndSwap(nil, t) {
			t.id = i
			p.running.Add(1)
			go t.run()
			return true
		}
	}
	p.live.Add(-1)
	return false
}

// end ends the service. Threads at ring 3 leave at their next return to the
// kernel, which the kick brings about; waiting threads leave at once.
func (p *Process) end(e Exit) {
	p.endOnce.Do(func() {
		p.exit = e
		p.dead.Store(true)
		close(p.ended)
		ring3.KickUserCPUs()
	})
}

// Kill ends the service as if it had exited with code.
func (p *Process) Kill(code int) { p.end(Exit{Code: code}) }

// Wait blocks until the service has ended and all its threads are gone.
func (p *Process) Wait() Exit {
	<-p.ended
	p.running.Wait()
	return p.exit
}

// Stats returns the number of system calls the service has made and the
// number of stays at ring 3 that ended for another reason.
func (p *Process) Stats() (syscalls, otherReturns uint64) {
	syscalls = p.syscalls.Load()
	for i := range p.threads {
		if t := p.threads[i].Load(); t != nil {
			syscalls += t.calls.Load() // of a running thread: up to 1023 behind
		}
	}
	return syscalls, p.stays.Load()
}

// Dump describes the service's threads for diagnosis: where each one last
// left ring 3 and why. It reads the registers without stopping the threads,
// so a running thread's values can be torn.
func (p *Process) Dump() string {
	var b []byte
	for i := range p.threads {
		t := p.threads[i].Load()
		if t == nil {
			continue
		}
		r := &t.regs
		b = fmt.Appendf(b, "thread %d: waiting=%v calls~%d last vector %#x rax %#x rip %#x rsp %#x fs %#x\n",
			t.id, t.waiting.Load(), t.calls.Load(), r.Vector, r.RAX, r.RIP, r.RSP, r.FSBase)
	}
	return string(b)
}

// run is the goroutine of a thread: it alternates between the thread at
// ring 3 and the kernel's work for it.
func (t *thread) run() {
	p := t.p
	defer func() {
		p.threads[t.id].Store(nil)
		if p.live.Add(-1) == 0 {
			p.end(Exit{}) // the last thread left without an exit call
		}
		p.running.Done()
	}()
	r := &t.regs
	slice := ring3.SliceTSC()
	since := ring3.TSC()
	var calls uint64
	defer func() {
		t.calls.Store(0)
		p.syscalls.Add(calls)
	}()
	for !p.dead.Load() {
		if ring3.Enter(p.space, r) < 0 {
			// This CPU cannot run threads. Another one may.
			runtime.Gosched()
			continue
		}
		switch v := r.Vector; {
		case v == ring3.VectorSyscall:
			calls++
			if calls&1023 == 0 {
				t.calls.Store(calls)
			}
			if !t.syscall() {
				return
			}
			r.Sysret = 1
			// A thread that makes system calls all the time must
			// not keep the kernel's other goroutines off this CPU
			// for longer than one that makes none.
			// Looking at the clock every eighth call is exact
			// enough and keeps it off the path of most calls.
			if slice != 0 && calls&7 == 0 && ring3.TSC()-since > slice {
				t.yield()
				since = ring3.TSC()
			}
		case v >= 32 || v == 2:
			// A device interrupt, already handled, or a
			// non-maskable one, which is nobody's fault.
			r.Sysret = 0
			p.stays.Add(1)
			if v != 2 {
				t.yield()
				since = ring3.TSC()
			}
		default:
			p.end(Exit{Fault: &Fault{
				Vector: v, Error: r.Error, Addr: r.CR2, RIP: r.RIP, RSP: r.RSP, Thread: t.id,
			}})
			return
		}
	}
}

// yield lets the kernel's other goroutines run on this CPU.
func (t *thread) yield() {
	if f := t.p.cfg.AfterInterrupt; f != nil {
		f()
	}
	runtime.Gosched()
}

// errno encodes an error as a system call's result.
func errno(e uint64) uint64 { return -e }

// syscall carries out the system call in the thread's registers. It returns
// false if the thread is over.
func (t *thread) syscall() bool {
	p := t.p
	r := &t.regs
	a, b := r.RDI, r.RSI
	var ret uint64
	switch r.RAX {
	case abi.SysWrite:
		ret = p.write(a, b)

	case abi.SysExit:
		p.end(Exit{Code: int(int32(a))})
		return false

	case abi.SysThreadCreate:
		if !p.startThread(a, b, r.RDX, r.R10) {
			ret = errno(abi.ErrAgain)
		}

	case abi.SysThreadExit:
		return false

	case abi.SysWait:
		if ns := int64(a); ns > 0 {
			t.timer.Reset(time.Duration(min(ns, abi.MaxWaitNS)))
			t.waiting.Store(true)
			select {
			case <-t.wake:
				t.timer.Stop()
			case <-t.timer.C:
			case <-p.ended:
				return false
			}
			t.waiting.Store(false)
		}

	case abi.SysWake:
		for i := range p.threads {
			if o := p.threads[i].Load(); o != nil && o != t {
				select {
				case o.wake <- struct{}{}:
				default:
				}
			}
		}

	case abi.SysRandom:
		buf, ok := p.userBuffer(a, b)
		switch {
		case b > abi.MaxRandom:
			ret = errno(abi.ErrInvalid)
		case !ok:
			ret = errno(abi.ErrFault)
		default:
			rand.Read(buf)
		}

	case abi.SysThreadPointer:
		// The CPU refuses a base outside its address width with an
		// exception at ring 0; the thread's own memory is all it can
		// have a use for.
		switch _, ok := p.userBytes(b-8, 8); {
		case a != abi.SetFS:
			ret = errno(abi.ErrInvalid)
		case !ok:
			ret = errno(abi.ErrFault)
		default:
			r.FSBase = b
		}

	default:
		ret = errno(abi.ErrNoSys)
	}
	r.RAX = ret
	return true
}

// write passes n bytes at va to the service's output.
func (p *Process) write(va, n uint64) uint64 {
	if n > abi.MaxWrite {
		return errno(abi.ErrInvalid)
	}
	buf, ok := p.userBytes(va, n)
	if !ok {
		return errno(abi.ErrFault)
	}
	if p.cfg.Output != nil {
		p.outMu.Lock()
		p.outBuf = append(p.outBuf[:0], buf...)
		p.cfg.Output(p.outBuf)
		p.outMu.Unlock()
	}
	return 0
}
