// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package ring3 holds the CPU set-up needed to run code at privilege level
// 3 and to come back from it: a descriptor table and task state segment per
// CPU, handlers for the CPU exceptions, the system-call entry, and the
// switch itself.
//
// A thread at ring 3 runs on page tables of its own (Space) that hold its
// memory and the small part of the kernel the CPU needs for the way back;
// Enter runs it until it makes a system call, faults or is interrupted.
// Probe checks the mechanism with a hand-written stub and measures what a
// crossing costs.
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
	msrSysenterCS   = 0x174
	msrFSBase       = 0xc0000100
	msrGSBase       = 0xc0000101
	msrKernelGSBase = 0xc0000102

	eferSCE = 1 << 0
	eferNXE = 1 << 11

	cr4UMIP     = 1 << 11
	cr4OSXSAVE  = 1 << 18
	cr4FSGSBASE = 1 << 16
	cr4PCIDE    = 1 << 17
	cr4SMEP     = 1 << 20
	cr4SMAP     = 1 << 21

	// Flags cleared on system-call entry: trap, interrupt, direction,
	// I/O privilege, nested task, alignment check.
	syscallFlagMask = 1<<8 | 1<<9 | 1<<10 | 3<<12 | 1<<14 | 1<<18
)

// cpuState is the per-CPU state. While a CPU runs kernel code its GS base
// points at its own; the assembly finds it there. It is the first page of
// the CPU's cpuArea.
type cpuState struct {
	self      uintptr // address of this cpuState
	kernelRSP uintptr // kernel stack pointer saved by enterUser
	regs      uintptr // *Regs of the running enterUser call, or 0
	kernelCR3 uint64  // page tables to return to, 0 if they were not switched
	userCR3   uint64  // page tables of the running enterUser call, or 0
	scratch   [3]uint64
	fastCount uint64 // system calls still to answer without leaving assembly
	fastFlags uint64 // fast* bits

	noFlush    uint64  // bit 63 once this CPU uses process-context identifiers
	kernelFS   uint64  // the runtime's thread pointer during a stay
	intTop     uintptr // top of intStack
	kernelRoot uint64  // the kernel's page tables, for the fault handler
	inUser     uint32  // 0, userRunning or userKicked
	index      uint32
	apicID     uint32

	// spaceID is the Space whose translations this CPU has cached under
	// the identifier for ring 3. tickUntil is the time-stamp counter
	// value up to which the CPU's timer is known to be armed.
	spaceID   uint64
	tickUntil uint64

	gdtr [10]byte
	idtr [10]byte
	gdt  [7]uint64
	tss  [104]byte
}

// cpuArea is everything of one CPU that must stay mapped while it runs a
// thread at ring 3 on other page tables. It is a whole number of pages.
type cpuArea struct {
	cpuState
	_ [pageSize - unsafe.Sizeof(cpuState{})]byte

	intStack [intStackSize]byte // interrupts and exceptions taken at ring 3
	dfStack  [istStackSize]byte
	nmiStack [istStackSize]byte
	mcStack  [istStackSize]byte
}

const cpuAreaSize = unsafe.Sizeof(cpuArea{})

// Values of cpuState.inUser.
const (
	userRunning = 1 // in a stay at ring 3
	userKicked  = 2 // and another CPU has sent it an interrupt to end the stay
)

// Work the system-call entry does per call while fastCount is running.
const (
	fastSwitchCR3 = 1 << 0 // go to the kernel page tables and back
	fastIBPB      = 1 << 1 // write the indirect branch predictor barrier
)

var (
	// cpuMem holds the per-CPU areas, page-aligned (see cpuAt).
	cpuMem   [maxCPUs*cpuAreaSize + pageSize]byte
	cpuCount uint32

	// What the firmware handed over, read on the first CPU before
	// InstallCPU changed anything.
	firmwareEFER, firmwareCR4 uint64
)

// cpuBase is the address of the first per-CPU area.
//
//go:nosplit
func cpuBase() uintptr {
	return (uintptr(unsafe.Pointer(&cpuMem[0])) + pageSize - 1) &^ (pageSize - 1)
}

//go:nosplit
func cpuAt(i uint32) *cpuArea {
	return (*cpuArea)(unsafe.Pointer(cpuBase() + uintptr(i)*cpuAreaSize))
}

// defined in cpu_amd64.s and switch_amd64.s
//
//go:noescape
func loadTables(gdtr *[10]byte)

//go:noescape
func lidt(idtr *[10]byte)

func clearBreakpoints()

func rdmsr(msr uint32) uint64
func wrmsr(msr uint32, v uint64)
func thisCPU() *cpuArea
func sendIPI(apicID, vector uint32)

func stackTop(b []byte) uint64 {
	return uint64(uintptr(unsafe.Pointer(&b[0]))+uintptr(len(b))) &^ 15
}

func put64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

// InstallCPU gives the calling CPU its own descriptor table and task state
// segment, loads the interrupt table, enables the system-call instruction
// and switches on the protections the firmware leaves off. It reports
// whether the CPU is set up.
//
// Call it with interrupts disabled, after the handlers of the device
// interrupts are registered (SetHandler). It does not allocate, block or
// print.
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
		buildIDT()
	}
	c := cpuAt(i)
	c.index = i
	c.self = uintptr(unsafe.Pointer(c))
	c.intTop = uintptr(stackTop(c.intStack[:]))
	c.kernelRoot = readCR3() & pteAddr
	_, b, _, _ := cpuid(1, 0)
	c.apicID = b >> 24

	// Task state segment: the stack for entries from ring 3, three
	// stacks for exceptions that must not trust the current one, and no
	// I/O permission bitmap.
	put64(c.tss[4:], uint64(c.intTop))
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
	c.idtr[0], c.idtr[1] = 0xff, 0x0f // 256 gates of 16 bytes
	put64(c.idtr[2:], uint64(idtBase()))
	lidt(&c.idtr)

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
	wrmsr(msrLSTAR, uint64(entryAddr(entrySyscall)))
	wrmsr(msrSFMASK, syscallFlagMask)

	// Also off as the firmware leaves them: the instructions that read
	// and write the FS and GS base, which the switch uses for the thread
	// pointer, and the two protections that stop the kernel from running
	// or touching pages that ring 3 can reach. The kernel reads and
	// writes the memory of ring 3 through its own mapping of it.
	// What the firmware may have left behind and ring 3 could use: an
	// entry point for the SYSENTER instruction, which would lead to ring
	// 0 without any of the above, and breakpoints, which could raise a
	// debug exception at a moment the kernel is not prepared for.
	wrmsr(msrSysenterCS, 0)
	clearBreakpoints()

	_, b7, c7, _ := cpuid(7, 0)
	cr4 := readCR4()
	// Ring 3 has no business reading where the descriptor and interrupt
	// tables lie.
	if c7>>2&1 != 0 {
		cr4 |= cr4UMIP
	}
	if b7&1 != 0 {
		cr4 |= cr4FSGSBASE
	}
	if b7>>7&1 != 0 {
		cr4 |= cr4SMEP
	}
	if b7>>20&1 != 0 {
		cr4 |= cr4SMAP
	}
	writeCR4(cr4)
	// A CPU other than the first started on the boot page, which has
	// since lost or is about to lose its write and execute rights (see
	// SealBoot). Drop the translation this CPU still has for it.
	flushTLB()
	return true
}

// currentCPU returns the calling CPU's area, or nil before InstallCPU ran
// on it. The caller must stay on the CPU while it uses the result.
//
//go:nosplit
func currentCPU() *cpuArea {
	p := uintptr(rdmsr(msrGSBase))
	lo := cpuBase()
	if p < lo || p >= lo+maxCPUs*cpuAreaSize || (p-lo)%cpuAreaSize != 0 {
		return nil
	}
	return (*cpuArea)(unsafe.Pointer(p))
}

// CPUs returns the number of CPUs InstallCPU has set up.
func CPUs() int { return int(atomic.LoadUint32(&cpuCount)) }
