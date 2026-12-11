// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package ring3 holds the CPU set-up needed to run code at privilege level
// 3 and to come back from it: a descriptor table and task state segment per
// CPU, handlers for the CPU exceptions, the system-call entry, and the
// switch itself.
//
// This is phase 0 of the ring 3 plan. It can enter a hand-written stub at
// ring 3 and measure what a crossing costs (see Probe). It does not yet
// isolate anything: the stub runs on page tables that still map all kernel
// memory, as supervisor pages.
package ring3

import (
	"sync/atomic"
	"unsafe"
)

// Segment selectors of the descriptor table every CPU loads. The order of
// the kernel pair and of the user pair is fixed by SYSCALL and SYSRET.
const (
	KernelCode = 0x08
	KernelData = 0x10
	UserData   = 0x18 | 3
	UserCode   = 0x20 | 3
	tssSel     = 0x28
)

// Interrupt stack table slots used by the exception gates.
const (
	istNone        = 0
	istDoubleFault = 1
	istNMI         = 2
	istMachineChk  = 3
)

const (
	maxCPUs = 64

	intStackSize = 16 << 10
	istStackSize = 8 << 10

	msrEFER         = 0xc0000080
	msrSTAR         = 0xc0000081
	msrLSTAR        = 0xc0000082
	msrSFMASK       = 0xc0000084
	msrFSBase       = 0xc0000100
	msrGSBase       = 0xc0000101
	msrKernelGSBase = 0xc0000102

	eferSCE = 1 << 0
	eferNXE = 1 << 11

	// Flags cleared on system-call entry: trap, interrupt, direction,
	// I/O privilege, nested task, alignment check.
	syscallFlagMask = 1<<8 | 1<<9 | 1<<10 | 3<<12 | 1<<14 | 1<<18
)

// cpuArea is the per-CPU state. While a CPU runs kernel code its GS base
// points at its own cpuArea; the assembly finds it there.
//
// The first fields are read and written by entry_amd64.s.
type cpuArea struct {
	self      uintptr // address of this cpuArea
	kernelRSP uintptr // kernel stack pointer saved by enterUser
	regs      uintptr // *Regs of the running enterUser call, or 0
	kernelCR3 uint64  // page tables to return to, 0 if they were not switched
	userCR3   uint64  // page tables of the running enterUser call
	scratch   [3]uint64
	fastCount uint64 // system calls still to answer without leaving assembly
	fastFlags uint64 // fast* bits

	index uint32
	gdtr  [10]byte
	gdt   [7]uint64
	tss   [104]byte

	intStack [intStackSize]byte // interrupts and exceptions taken at ring 3
	dfStack  [istStackSize]byte
	nmiStack [istStackSize]byte
	mcStack  [istStackSize]byte
}

// Work the system-call entry does per call while fastCount is running.
const (
	fastSwitchCR3 = 1 << 0 // go to the kernel page tables and back
	fastIBPB      = 1 << 1 // write the indirect branch predictor barrier
)

var (
	cpus     [maxCPUs]cpuArea
	cpuCount uint32

	// What the firmware handed over, read on the first CPU before
	// InstallCPU changed anything.
	firmwareEFER, firmwareCR4 uint64
)

// defined in entry_amd64.s
func loadTables(gdtr *[10]byte)
func rdmsr(msr uint32) uint64
func wrmsr(msr uint32, v uint64)
func thisCPU() *cpuArea
func syscallEntryAddr() uintptr

// excTable holds the entry points for vectors 0 to 31.
var excTable [32]uintptr

// ExceptionGate returns the handler for CPU exception vector v and the
// interrupt stack table slot its gate must name. The gates are only valid on
// a CPU where InstallCPU has run.
func ExceptionGate(v int) (handler uintptr, ist uint8) {
	switch v {
	case 2:
		ist = istNMI
	case 8:
		ist = istDoubleFault
	case 18:
		ist = istMachineChk
	}
	return excTable[v], ist
}

func stackTop(b []byte) uint64 {
	return uint64(uintptr(unsafe.Pointer(&b[0]))+uintptr(len(b))) &^ 15
}

func put64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

// InstallCPU gives the calling CPU its own descriptor table and task state
// segment and enables the system-call instruction. It reports whether the
// CPU is set up.
//
// Call it with interrupts disabled, before the CPU's interrupt table is
// loaded: the gates of that table must use KernelCode. It does not allocate,
// block or print.
//
//go:nosplit
func InstallCPU() bool {
	if c := currentCPU(); c != nil {
		return true
	}
	i := atomic.AddUint32(&cpuCount, 1) - 1
	if i >= maxCPUs {
		return false
	}
	if i == 0 {
		firmwareEFER, firmwareCR4 = rdmsr(msrEFER), readCR4()
	}
	c := &cpus[i]
	c.index = i
	c.self = uintptr(unsafe.Pointer(c))

	// Task state segment: the stack for entries from ring 3, three
	// stacks for exceptions that must not trust the current one, and no
	// I/O permission bitmap.
	put64(c.tss[4:], stackTop(c.intStack[:]))
	put64(c.tss[36+8*(istDoubleFault-1):], stackTop(c.dfStack[:]))
	put64(c.tss[36+8*(istNMI-1):], stackTop(c.nmiStack[:]))
	put64(c.tss[36+8*(istMachineChk-1):], stackTop(c.mcStack[:]))
	c.tss[102] = byte(len(c.tss))

	base := uint64(uintptr(unsafe.Pointer(&c.tss[0])))
	limit := uint64(len(c.tss) - 1)
	c.gdt[1] = 0x00209a0000000000 // ring 0 code, 64-bit
	c.gdt[2] = 0x0000920000000000 // ring 0 data
	c.gdt[3] = 0x0000f20000000000 // ring 3 data
	c.gdt[4] = 0x0020fa0000000000 // ring 3 code, 64-bit
	c.gdt[5] = limit | (base&0xffffff)<<16 | 0x89<<40 | (base>>24&0xff)<<56
	c.gdt[6] = base >> 32

	c.gdtr[0] = byte(len(c.gdt)*8 - 1)
	put64(c.gdtr[2:], uint64(uintptr(unsafe.Pointer(&c.gdt[0]))))
	loadTables(&c.gdtr)

	wrmsr(msrGSBase, uint64(c.self))
	wrmsr(msrKernelGSBase, 0)
	// The EC2 firmware leaves the no-execute bit of page-table entries
	// disabled. While it is off the bit is reserved and must be clear, so
	// no existing entry changes meaning when it is switched on.
	wrmsr(msrEFER, rdmsr(msrEFER)|eferSCE|eferNXE)
	// SYSCALL loads CS from bits 32-47 and SS from that plus 8. SYSRET
	// to 64-bit code loads CS from bits 48-63 plus 16 and SS from that
	// plus 8.
	wrmsr(msrSTAR, KernelCode<<32|(UserData-8)<<48)
	wrmsr(msrLSTAR, uint64(syscallEntryAddr()))
	wrmsr(msrSFMASK, syscallFlagMask)
	return true
}

// currentCPU returns the calling CPU's area, or nil before InstallCPU ran
// on it. The caller must stay on the CPU while it uses the result.
//
//go:nosplit
func currentCPU() *cpuArea {
	p := uintptr(rdmsr(msrGSBase))
	lo := uintptr(unsafe.Pointer(&cpus[0]))
	if p < lo || p >= lo+unsafe.Sizeof(cpus) {
		return nil
	}
	return (*cpuArea)(unsafe.Pointer(p))
}

// CPUs returns the number of CPUs InstallCPU has set up.
func CPUs() int { return int(atomic.LoadUint32(&cpuCount)) }
