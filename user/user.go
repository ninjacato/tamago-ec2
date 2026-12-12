// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package user makes a Go program run as a service at ring 3 under the
// tamago-ec2 kernel. It supplies what the TamaGo runtime asks of its
// environment (runtime/goos) through the kernel's system calls.
//
// Build the service with GOOS=tamago GOARCH=amd64, the same GOOSPKG as the
// kernel, and the linker flags
//
//	-E cpuinit -T 0x8000010000 -R 0x1000
//
// and import this package from it. The kernel loads the resulting ELF file
// (package proc).
package user

import (
	"runtime"
	"runtime/debug"
	"runtime/goos"
	"sync/atomic"
	"unsafe"

	"github.com/ninjacato/tamago-ec2/user/abi"
)

// The runtime's memory. cpuinit fills in start and size from the kernel's
// information page before the runtime looks at them.
//
//go:linkname ramStart runtime/goos.RamStart
var ramStart uint64

//go:linkname ramSize runtime/goos.RamSize
var ramSize uint64

//go:linkname ramStackOffset runtime/goos.RamStackOffset
var ramStackOffset uint64 = 0x100

// defined in user_amd64.s
func sysWrite(buf *byte, n int)
func sysExit(code int32)
func sysThreadCreate(a, b, c unsafe.Pointer) int
func sysWait(ns int64, seen uint32)
func sysWake()
func sysRandom(buf *byte, n int)
func infoWord(offset uintptr) uint64
func currentG() uintptr
func clock() int64

// Syscall makes a system call of package abi and returns its result. It is
// for packages that sit on top of this one (user/socket); programs have no
// use for it.
func Syscall(nr, a, b, c uintptr) uintptr

// Info returns the eight bytes at an abi.Info* offset of the kernel's
// information page.
func Info(offset uintptr) uint64 { return infoWord(offset) }

// poller is what SetPoller installed.
var poller func() (seen uint32, woke bool)

// SetPoller installs the function that reads the kernel's event ring. A
// thread calls it when it has nothing to run, on the scheduler's stack: it
// must not block, allocate or use much stack. It returns how many of the
// ring's entries have been read, and whether it made a goroutine runnable.
// Call SetPoller before the first socket exists, from an init function.
func SetPoller(f func() (seen uint32, woke bool)) { poller = f }

// nanotime reads the time-stamp counter and scales it with the values in
// the information page, as the kernel does for its own clock. No system
// call.
//
//go:linkname nanotime runtime/goos.Nanotime
//go:nosplit
func nanotime() int64 { return clock() }

//go:linkname hwinit0 runtime/goos.Hwinit0
func hwinit0() {}

//go:linkname initRNG runtime/goos.InitRNG
func initRNG() {}

//go:linkname getRandomData runtime/goos.GetRandomData
func getRandomData(b []byte) {
	for len(b) > 0 {
		n := min(len(b), abi.MaxRandom)
		sysRandom(&b[0], n)
		b = b[n:]
	}
}

// out collects the runtime's output, which arrives one byte at a time, into
// lines, so that a line costs one system call. Any thread may print, also
// while it panics, so the buffer is static and guarded by a spin lock.
var out struct {
	lock uint32
	n    int
	buf  [512]byte
}

//go:nosplit
func lockOut() {
	for !atomic.CompareAndSwapUint32(&out.lock, 0, 1) {
	}
}

//go:nosplit
func flushOut() {
	if out.n > 0 {
		sysWrite(&out.buf[0], out.n)
		out.n = 0
	}
}

//go:linkname printk runtime/goos.Printk
//go:nosplit
func printk(c byte) {
	lockOut()
	out.buf[out.n] = c
	out.n++
	if c == '\n' || out.n == len(out.buf) {
		flushOut()
	}
	atomic.StoreUint32(&out.lock, 0)
}

func exit(code int32) {
	lockOut()
	flushOut()
	sysExit(code)
}

//go:linkname hwinit1 runtime/goos.Hwinit1
func hwinit1() {
	goos.Exit = exit
	goos.Task = task
	goos.Idle = idle
	goos.WakeIdle = wakeIdle
}

// Threads returns the number of threads the kernel lets the service run,
// which is the number of CPUs.
func Threads() int { return int(infoWord(abi.InfoThreads)) }

func init() {
	if n := Threads(); n > 1 {
		runtime.GOMAXPROCS(n)
	}
	// The service's memory is its own and of fixed size. Go's default,
	// to collect whenever the heap has doubled, makes a service with a
	// few megabytes of live data collect a hundred times a second under
	// load. So the collector runs when half the memory is in use
	// instead. A service that wants otherwise calls the same two
	// functions itself.
	debug.SetMemoryLimit(int64(infoWord(abi.InfoRAMSize) / 2))
	debug.SetGCPercent(-1)
}

// task starts a thread for the runtime. The runtime hands over a stack, but
// a thread must start on the stack of its scheduler goroutine g0, so that
// the stack bounds the runtime checks agree with the stack pointer. The top
// of the stack that was handed over holds the thread's pointer to g0
// instead (see threadStart in user_amd64.s).
//
// It can be called without a P, so it must not allocate.
//
//go:nosplit
func task(sp, mp, gp, fn unsafe.Pointer) {
	if sysThreadCreate(sp, gp, fn) != 0 {
		// The runtime never asks for more threads than GOMAXPROCS,
		// which init set to what the kernel allows.
		print("user: the kernel refused a thread\n")
		exit(2)
	}
}

const (
	// A thread that finds nothing to run looks again for idleSpinNS
	// before it asks the kernel to wait. The kernel keeps a CPU awake
	// for a while after its last work in any case, so this is short.
	idleSpinNS = 0
	// A waiting thread is woken when the runtime needs every thread (to
	// stop the world, for example) and when the kernel has an event for
	// the service. It only notices a goroutine made runnable by another
	// thread when its wait ends; the kernel ends the wait after
	// abi.WaitShareNS while another thread runs. The thread that made
	// the goroutine runnable usually runs it sooner itself; the kernel's
	// own idle loop makes the same trade. With every thread waiting,
	// nothing but a timer, an event or a wake can bring work, so the
	// wait is as long as the next timer allows.
	// Waits shorter than idleMinWaitNS are not worth a system call.
	idleMinWaitNS = 5_000
	// Two idle calls further apart than idleGapNS mean the thread ran
	// something in between.
	idleGapNS = 50_000

	maxThreads = 64
)

// idleThread is the idle bookkeeping of one thread, found by its g0.
type idleThread struct {
	g0       atomic.Uintptr
	lastCall int64
	since    int64
	seenWake uint32
}

var (
	idleThreads [maxThreads]idleThread
	// wakeSeq counts wakeIdle calls and waiters the threads that are in
	// SysWait or about to be.
	wakeSeq uint32
	waiters int32
)

// idle is goos.Idle: the scheduler calls it, on the thread's g0, whenever it
// finds nothing to run. until is the next timer deadline it knows of, or
// zero. Returning makes the scheduler look for work again.
func idle(until int64) {
	g0 := currentG()
	var t *idleThread
	for i := range idleThreads {
		c := &idleThreads[i]
		if owner := c.g0.Load(); owner == g0 || owner == 0 && c.g0.CompareAndSwap(0, g0) {
			t = c
			break
		}
	}
	if t == nil {
		return
	}

	now := nanotime()
	if now-t.lastCall > idleGapNS {
		t.since = now
	}
	t.lastCall = now

	seq := atomic.LoadUint32(&wakeSeq)
	if seq != t.seenWake {
		t.seenWake = seq
		return
	}
	if now-t.since < idleSpinNS {
		return
	}
	var seen uint32
	if poller != nil {
		var woke bool
		if seen, woke = poller(); woke {
			return
		}
	}
	wait := int64(abi.MaxWaitNS)
	if until != 0 && until-now < wait {
		wait = until - now
	}
	if wait < idleMinWaitNS {
		return
	}

	// The thread announces the wait before it looks at wakeSeq one last
	// time, and wakeIdle moves wakeSeq before it looks for waiters, so
	// one of the two always notices the other. A wake that the kernel
	// receives before the wait is kept for it.
	atomic.AddInt32(&waiters, 1)
	if atomic.LoadUint32(&wakeSeq) == seq {
		sysWait(wait, seen)
	}
	atomic.AddInt32(&waiters, -1)
	t.lastCall = nanotime()
	if poller != nil {
		// What ended the wait is most likely an event: pass it on
		// before the scheduler looks for work.
		poller()
	}
}

// wakeIdle is goos.WakeIdle. It runs on any stack, with scheduler locks
// held.
//
//go:nosplit
func wakeIdle(urgent bool) {
	atomic.AddUint32(&wakeSeq, 1)
	if urgent && atomic.LoadInt32(&waiters) != 0 {
		sysWake()
	}
}
