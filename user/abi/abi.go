// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

// Package abi holds what the kernel and a service at ring 3 must agree on:
// where the service's memory lies, the numbers of the system calls and the
// layout of the page of information the kernel keeps for the service.
//
// A system call is made with the SYSCALL instruction: the number in RAX,
// up to five arguments in RDI, RSI, RDX, R10 and R8, the result in RAX.
// Results from -4095 to -1 are errors (the negated Err* values). The kernel
// preserves every other general register except RCX and R11, which the
// instruction itself overwrites. It does not preserve the x87 and SSE
// registers apart from their control words.
package abi

const (
	// Base is the lowest address of the service's memory. The kernel maps
	// the memory it has set aside for the service there, and the
	// service's runtime takes all of it as its own: image, heap and
	// stacks. It lies above everything the kernel maps at its own
	// addresses and within the 40 bits the runtime's heap can address.
	Base = 0x80_0000_0000

	// InfoAddr is the address of the page described by the Info*
	// offsets. The service can only read it.
	InfoAddr = Base + 0x1000

	// TextAddr is the address the service must be linked at (-T). The
	// image's first segment starts one page below, with the file's
	// headers.
	TextAddr = Base + 0x10000

	// InfoMagic identifies the information page and the version of this
	// interface.
	InfoMagic = 0x3176732d32636574 // "tec2-sv1"
)

// Offsets in the information page. All fields are 8 bytes.
const (
	InfoMagicOff = 0x00
	// Start and size of the service's memory.
	InfoRAMStart = 0x08
	InfoRAMSize  = 0x10
	// Number of threads the service may run, which is the number of
	// CPUs.
	InfoThreads = 0x18
	// Time: nanoseconds = int64(float64(time-stamp counter) * multiplier)
	// + offset, the kernel's own clock. The multiplier is a float64. The
	// kernel may change the offset at any time; each field is read and
	// written in one piece.
	InfoTimeMult   = 0x20
	InfoTimeOffset = 0x28
)

// System calls.
const (
	// SysWrite(buf, n) appends n bytes to the service's output, which
	// the kernel logs.
	SysWrite = 1
	// SysExit(code) ends the service.
	SysExit = 2
	// SysThreadCreate(entry, a, b, c) starts a thread at entry with a,
	// b and c in RDI, RSI and RDX, every other register zero and no
	// stack.
	SysThreadCreate = 3
	// SysThreadExit() ends the calling thread.
	SysThreadExit = 4
	// SysWait(ns) blocks the calling thread for at most ns nanoseconds,
	// or until SysWake. A wake that arrives before the wait is not lost.
	SysWait = 5
	// SysWake() ends the wait of every thread of the service.
	SysWake = 6
	// SysRandom(buf, n) fills n bytes with random data.
	SysRandom = 7
	// SysThreadPointer(SetFS, addr) sets the calling thread's FS base.
	// The number and the first argument are the ones the Go runtime
	// uses on its own when it does not run at ring 0.
	SysThreadPointer = 158
	SetFS            = 0x1002
)

// Errors.
const (
	ErrAgain   = 11 // no more threads
	ErrFault   = 14 // a buffer outside the service's memory
	ErrInvalid = 22
	ErrNoSys   = 38 // no such system call
)

// Limits on single calls.
const (
	MaxWrite  = 64 << 10
	MaxRandom = 4 << 10
	// MaxWaitNS is the longest one SysWait blocks.
	MaxWaitNS = 10_000_000_000
)
