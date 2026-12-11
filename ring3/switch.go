// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import "unsafe"

// VectorSyscall is the Vector value of a return through the system-call
// instruction. Values below 32 are CPU exception vectors.
const VectorSyscall = 0x100

// Regs is the register state of code running at ring 3, and the reason it
// last stopped running.
type Regs struct {
	RAX, RBX, RCX, RDX, RSI, RDI, RBP    uint64
	R8, R9, R10, R11, R12, R13, R14, R15 uint64
	RIP, RSP, RFLAGS                     uint64

	// Set on return from enterUser.
	Vector uint64 // VectorSyscall, an exception vector (below 32) or an interrupt vector
	Error  uint64 // error code of the exception
	CR2    uint64 // faulting address of a page fault

	// CR3, if not zero, is loaded for the stay at ring 3 and the
	// previous value restored on return. Bit 63 keeps the translation
	// cache on both loads; the CPU must then have process-context
	// identifiers enabled (see usePCID). Enter sets it.
	CR3 uint64
	// Sysret selects the SYSRET instruction for the entry. It is only
	// valid after a return with VectorSyscall, because SYSRET cannot
	// restore RCX and R11, and RIP must be a canonical lower-half
	// address.
	Sysret uint64

	// Flags holds regs* bits.
	Flags uint64
	// With regsThread: the thread pointer (FS base), and the x87 and
	// SSE state. FP must point to 512 bytes aligned to 16. FPSaved says
	// that it holds the state of a stay that an interrupt or an
	// exception ended; after a system call only MXCSR is kept.
	FSBase  uint64
	FP      unsafe.Pointer
	FPSaved uint64
	MXCSR   uint32
	_       uint32
}

// FPState holds the memory image of the x87 and SSE registers (FXSAVE),
// which must be aligned to 16 bytes.
type FPState struct {
	buf [512 + 16]byte
}

func (f *FPState) pointer() unsafe.Pointer {
	p := (uintptr(unsafe.Pointer(&f.buf[0])) + 15) &^ 15
	return unsafe.Add(unsafe.Pointer(&f.buf[0]), p-uintptr(unsafe.Pointer(&f.buf[0])))
}

// Thread prepares r for a thread of a program: its stays carry a thread
// pointer and floating-point state, kept in fp between them.
func (r *Regs) Thread(fp *FPState) {
	r.Flags |= regsThread
	r.FP = fp.pointer()
	r.FPSaved = 0
	r.MXCSR = mxcsrDefault
	r.RFLAGS = userFlags
}

// regsThread makes a stay carry the state a thread of a program needs
// beyond the general registers: its thread pointer and its floating-point
// state. The CPU must offer the FSGSBASE instructions.
const regsThread = 1 << 0

// mxcsrDefault masks all floating-point exceptions and rounds to nearest.
const mxcsrDefault = 0x1f80

// enterUser runs code at ring 3 with the registers in r until it makes a
// system call, raises an exception or a device interrupt arrives, and
// stores the registers and the reason in r.
//
// The calling goroutine keeps its CPU for the whole stay. InstallCPU must
// have run on that CPU. Use Enter.
//
//go:noescape
func enterUser(r *Regs)

// userFlags are the flags a stay at ring 3 starts with: interrupts enabled
// and the bit that always reads as one.
const userFlags = 1<<9 | 1<<1

// defined in cpu_amd64.s
func readCR0() uint64
func readCR3() uint64
func readCR4() uint64
func writeCR4(v uint64)
func xgetbv0() uint64
func cpuid(leaf, sub uint32) (a, b, c, d uint32)
func rdtsc() uint64
func read32(addr uintptr) uint32
func write32(addr uintptr, v uint32)
func pokeProtected(addr uintptr, v uint64)
func wrmsrLoop(msr uint32, v uint64, n int)
func xsaveLoop(area *byte, mask uint64, n int)
func fxsaveLoop(area *byte, n int)
func xsetbv0(v uint64)
func flushTLB()
func rewriteMSRLoop(msr uint32, n int)
func interruptsOn() bool
