// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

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
	Vector uint64 // VectorSyscall or the exception vector
	Error  uint64 // error code of the exception
	CR2    uint64 // faulting address of a page fault

	// CR3, if not zero, is loaded for the stay at ring 3 and the
	// previous value restored on return. Bit 63 keeps the translation
	// cache on both loads; the CPU must then have process-context
	// identifiers enabled (see usePCID).
	CR3 uint64
	// Sysret selects the SYSRET instruction for the entry. It is only
	// valid after a return with VectorSyscall, because SYSRET cannot
	// restore RCX and R11, and RIP must be a canonical lower-half
	// address.
	Sysret uint64
}

// enterUser runs code at ring 3 with the registers in r until it makes a
// system call or raises an exception, and stores the registers and the
// reason in r. Device interrupts that arrive meanwhile are handled and the
// stay continues.
//
// The calling goroutine keeps its CPU for the whole stay. InstallCPU must
// have run on that CPU.
//
//go:noescape
func enterUser(r *Regs)

// userFlags are the flags a stay at ring 3 starts with: interrupts enabled
// and the bit that always reads as one.
const userFlags = 1<<9 | 1<<1

// defined in entry_amd64.s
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
