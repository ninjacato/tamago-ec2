// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import "sync/atomic"

// What the bootstrap tells this package about the machine. All are set
// before the first thread runs.
var (
	// spaceCPUs is the number of CPUs whose per-CPU areas the page
	// tables of ring 3 map.
	spaceCPUs uint32
	// tickTicks is the count to write to a CPU's one-shot timer for one
	// time slice at ring 3, and tickTSC the same span in time-stamp
	// counter ticks. Zero: stays are not bounded.
	tickTicks uint32
	tickTSC   uint64
	// kickVector is the interrupt sent to a CPU to end its stay at ring
	// 3. Zero: none is sent.
	kickVector uint32
)

// SetCPUs tells the package how many CPUs the machine runs on. Threads at
// ring 3 can only run on CPUs counted here.
func SetCPUs(n int) {
	if n > maxCPUs {
		n = maxCPUs
	}
	atomic.StoreUint32(&spaceCPUs, uint32(n))
}

// SetTick bounds a stay at ring 3: Enter arms the CPU's one-shot timer with
// ticks whenever it is not known to be running, and the timer's interrupt
// ends the stay like any other. tsc is the same span in time-stamp counter
// ticks. The timer must be set up as a one-shot timer with a device vector.
func SetTick(ticks uint32, tsc uint64) {
	tickTicks, tickTSC = ticks, tsc
}

// SetKick names the interrupt vector that KickUserCPUs sends. Its handler
// only has to acknowledge it.
func SetKick(vector int) { kickVector = uint32(vector) }

// TimerChanged tells the package that the caller has written to the calling
// CPU's timer, so it can no longer count on the tick it armed.
//
//go:nosplit
func TimerChanged() {
	if c := currentCPU(); c != nil {
		c.tickUntil = 0
	}
}

// KickUserCPUs makes every other CPU that is running a thread at ring 3
// return to the kernel, by sending it an interrupt. The runtime needs this
// when it wants to stop all goroutines: one that waits at ring 3 only
// notices once it is back. It can run on any stack and does not allocate.
//
//go:nosplit
func KickUserCPUs() {
	if kickVector == 0 {
		return
	}
	n := atomic.LoadUint32(&cpuCount)
	if n > maxCPUs {
		n = maxCPUs
	}
	me := currentCPU()
	for i := uint32(0); i < n; i++ {
		c := cpuAt(i)
		if c == me {
			continue
		}
		if atomic.CompareAndSwapUint32(&c.inUser, userRunning, userKicked) {
			sendIPI(c.apicID, kickVector)
		}
	}
}

// Flags a thread may hold: the arithmetic flags, the direction flag and the
// CPUID flag. Everything else is cleared and the interrupt flag set before
// every stay.
const userFlagMask = 1<<0 | 1<<2 | 1<<4 | 1<<6 | 1<<7 | 1<<10 | 1<<11 | 1<<21

// userAddrEnd is the end of the lower half of the address space.
const userAddrEnd = 1 << 47

// Reasons Enter does not run a thread, as its return value.
const (
	// EnterNotReady: the calling CPU has no descriptor table, has
	// interrupts off or is not covered by the page tables of the Space.
	EnterNotReady = -1
)

// Enter runs the thread whose registers are in r at ring 3, on the page
// tables of s, until it makes a system call (r.Vector is VectorSyscall),
// raises an exception (a vector below 32) or a device interrupt arrives on
// the CPU (the interrupt's vector; the interrupt has been handled). r must
// have been prepared with Regs.Thread.
//
// It returns the index of the CPU the stay ran on, or a negative Enter*
// value if it did not run.
//
// The calling goroutine keeps its CPU for the stay. Set r.Sysret only when
// the previous return was a system call and the kernel has not changed RCX
// or R11.
//
//go:nosplit
func Enter(s *Space, r *Regs) int {
	c := currentCPU()
	if c == nil || !interruptsOn() || c.index >= s.cpus {
		return EnterNotReady
	}
	if r.RIP >= userAddrEnd {
		// Neither return instruction survives such an address at
		// ring 0. Report what the CPU would have reported at ring 3.
		r.Vector, r.Error = 13, 0
		return int(c.index)
	}
	r.RFLAGS = r.RFLAGS&userFlagMask | userFlags

	// The kernel's translations are cached under identifier 0 and those
	// of ring 3 under identifier 1, so neither switch empties the cache.
	// A CPU that last ran another Space drops what it has under 1.
	cr3 := uint64(s.root)
	if s.pcid {
		if c.noFlush == 0 {
			writeCR4(readCR4() | cr4PCIDE)
			c.noFlush = 1 << 63
		}
		cr3 |= 1
		if c.spaceID == s.id {
			cr3 |= 1 << 63
		} else {
			c.spaceID = s.id
		}
	}
	r.CR3 = cr3

	if tickTicks != 0 {
		if now := rdtsc(); now >= c.tickUntil {
			write32(lapicTimerIni, tickTicks)
			// The two clocks were measured against each other
			// once, briefly. Count on the timer for a little
			// less than its time, so that it is never believed
			// to be running after it has fired.
			c.tickUntil = now + tickTSC - tickTSC/8
		}
	}
	enterUser(r)
	return int(c.index)
}

// TSC returns the calling CPU's time-stamp counter.
//
//go:nosplit
func TSC() uint64 { return rdtsc() }

// SliceTSC returns the time slice of SetTick in time-stamp counter ticks, or
// zero if stays are not bounded.
func SliceTSC() uint64 { return tickTSC }
