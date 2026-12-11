// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "go_asm.h"
#include "textflag.h"

#define SWAPGS   BYTE $0x0f; BYTE $0x01; BYTE $0xf8
#define SYSRETQ  BYTE $0x48; BYTE $0x0f; BYTE $0x07

// Pops of values that another function pushed. Written as bytes because
// the assembler insists on balanced pushes and pops within one function.
#define POPFQ_RAW  BYTE $0x9d
#define POPBP_RAW  BYTE $0x5d

// func loadTables(gdtr *[10]byte)
//
// Loads the descriptor table, reloads every segment register from it and
// loads the task register. The FS base holds the runtime's thread pointer;
// loading the null selector clears it on Intel CPUs, so it is written back.
TEXT ·loadTables(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ	gdtr+0(FP), AX
	PUSHFQ
	CLI
	LGDT	(AX)
	PUSHQ	$const_KernelCode
	MOVQ	$loadTablesTail<>(SB), AX
	PUSHQ	AX
	RETFQ

TEXT loadTablesTail<>(SB),NOSPLIT|NOFRAME,$0
	MOVW	$const_KernelData, AX
	MOVW	AX, SS
	XORL	BX, BX
	MOVW	BX, DS
	MOVW	BX, ES
	MOVL	$const_msrFSBase, CX
	RDMSR
	MOVW	BX, FS
	WRMSR
	MOVW	BX, GS
	MOVW	$const_tssSel, AX
	LTR	AX
	POPFQ_RAW
	RET

// func rdmsr(msr uint32) uint64
TEXT ·rdmsr(SB),NOSPLIT,$0-16
	MOVL	msr+0(FP), CX
	RDMSR
	SHLQ	$32, DX
	ORQ	DX, AX
	MOVQ	AX, ret+8(FP)
	RET

// func wrmsr(msr uint32, v uint64)
TEXT ·wrmsr(SB),NOSPLIT,$0-16
	MOVL	msr+0(FP), CX
	MOVQ	v+8(FP), AX
	MOVQ	AX, DX
	SHRQ	$32, DX
	WRMSR
	RET

// func thisCPU() *cpuArea
TEXT ·thisCPU(SB),NOSPLIT,$0-8
	MOVQ	cpuArea_self(GS), AX
	MOVQ	AX, ret+0(FP)
	RET

// func syscallEntryAddr() uintptr
TEXT ·syscallEntryAddr(SB),NOSPLIT,$0-8
	MOVQ	$syscallEntry<>(SB), AX
	MOVQ	AX, ret+0(FP)
	RET

// func outb(port uint16, v uint8)
TEXT ·outb(SB),NOSPLIT,$0-3
	MOVW	port+0(FP), DX
	MOVB	v+2(FP), AX
	OUTB
	RET

// func inb(port uint16) uint8
TEXT ·inb(SB),NOSPLIT,$0-9
	MOVW	port+0(FP), DX
	INB
	MOVB	AX, ret+8(FP)
	RET

// func readCR0() uint64
TEXT ·readCR0(SB),NOSPLIT,$0-8
	MOVQ	CR0, AX
	MOVQ	AX, ret+0(FP)
	RET

// func readCR2() uint64
TEXT ·readCR2(SB),NOSPLIT,$0-8
	MOVQ	CR2, AX
	MOVQ	AX, ret+0(FP)
	RET

// func readCR3() uint64
TEXT ·readCR3(SB),NOSPLIT,$0-8
	MOVQ	CR3, AX
	MOVQ	AX, ret+0(FP)
	RET

// func readCR4() uint64
TEXT ·readCR4(SB),NOSPLIT,$0-8
	MOVQ	CR4, AX
	MOVQ	AX, ret+0(FP)
	RET

// func writeCR4(v uint64)
TEXT ·writeCR4(SB),NOSPLIT,$0-8
	MOVQ	v+0(FP), AX
	MOVQ	AX, CR4
	RET

// func xgetbv0() uint64
TEXT ·xgetbv0(SB),NOSPLIT,$0-8
	XORL	CX, CX
	XGETBV
	SHLQ	$32, DX
	ORQ	DX, AX
	MOVQ	AX, ret+0(FP)
	RET

// func cpuid(leaf, sub uint32) (a, b, c, d uint32)
TEXT ·cpuid(SB),NOSPLIT,$0-24
	MOVL	leaf+0(FP), AX
	MOVL	sub+4(FP), CX
	CPUID
	MOVL	AX, a+8(FP)
	MOVL	BX, b+12(FP)
	MOVL	CX, c+16(FP)
	MOVL	DX, d+20(FP)
	RET

// func rdtsc() uint64
TEXT ·rdtsc(SB),NOSPLIT,$0-8
	LFENCE
	RDTSC
	SHLQ	$32, DX
	ORQ	DX, AX
	MOVQ	AX, ret+0(FP)
	RET

// func read32(addr uintptr) uint32
TEXT ·read32(SB),NOSPLIT,$0-12
	MOVQ	addr+0(FP), AX
	MOVL	(AX), AX
	MOVL	AX, ret+8(FP)
	RET

// func write32(addr uintptr, v uint32)
TEXT ·write32(SB),NOSPLIT,$0-12
	MOVQ	addr+0(FP), AX
	MOVL	v+8(FP), DX
	MOVL	DX, (AX)
	RET

// func pokeProtected(addr uintptr, v uint64)
//
// Stores v at addr with write protection of supervisor pages switched off:
// the firmware maps its page tables read-only.
TEXT ·pokeProtected(SB),NOSPLIT,$0-16
	MOVQ	addr+0(FP), BX
	MOVQ	v+8(FP), DX
	PUSHFQ
	CLI
	MOVQ	CR0, AX
	MOVQ	AX, CX
	ANDQ	$~(1<<16), CX
	MOVQ	CX, CR0
	MOVQ	DX, (BX)
	MOVQ	AX, CR0
	POPFQ
	RET

// func flushTLB()
//
// Drops every cached translation of the calling CPU, global ones included.
TEXT ·flushTLB(SB),NOSPLIT,$0
	MOVQ	CR4, AX
	MOVQ	AX, CX
	ANDQ	$~(1<<7), CX
	MOVQ	CX, CR4
	MOVQ	CR3, CX
	MOVQ	CX, CR3
	MOVQ	AX, CR4
	RET

// func xsetbv0(v uint64)
TEXT ·xsetbv0(SB),NOSPLIT,$0-8
	MOVQ	v+0(FP), AX
	MOVQ	AX, DX
	SHRQ	$32, DX
	XORL	CX, CX
	XSETBV
	RET

// func fxsaveLoop(area *byte, n int)
//
// Saves and restores the x87 and SSE state n times.
TEXT ·fxsaveLoop(SB),NOSPLIT,$0-16
	MOVQ	area+0(FP), DI
	MOVQ	n+8(FP), BX
loop:
	FXSAVE64	(DI)
	FXRSTOR64	(DI)
	DECQ	BX
	JNZ	loop
	RET

// func rewriteMSRLoop(msr uint32, n int)
//
// Writes the calling CPU's current value of the register back to it n
// times. Reading and writing in one function keeps the value on its CPU.
TEXT ·rewriteMSRLoop(SB),NOSPLIT,$0-16
	MOVL	msr+0(FP), CX
	MOVQ	n+8(FP), BX
	RDMSR
loop:
	WRMSR
	DECQ	BX
	JNZ	loop
	RET

// func wrmsrLoop(msr uint32, v uint64, n int)
TEXT ·wrmsrLoop(SB),NOSPLIT,$0-24
	MOVQ	n+16(FP), BX
loop:
	MOVL	msr+0(FP), CX
	MOVQ	v+8(FP), AX
	MOVQ	AX, DX
	SHRQ	$32, DX
	WRMSR
	DECQ	BX
	JNZ	loop
	RET

// func xsaveLoop(area *byte, mask uint64, n int)
//
// Saves and restores the extended register state n times. The wide
// registers named in mask are written first, so that their state is in use
// and not in its initial configuration, which the CPU handles faster.
TEXT ·xsaveLoop(SB),NOSPLIT,$0-24
	MOVQ	area+0(FP), DI
	MOVQ	n+16(FP), BX
	MOVQ	mask+8(FP), AX
	BTQ	$2, AX
	JCC	noavx
	VCMPPS	$15, Y0, Y0, Y0	// all ones; needs AVX only
	VCMPPS	$15, Y9, Y9, Y9
noavx:
	MOVQ	mask+8(FP), AX
	ANDQ	$0xe0, AX
	CMPQ	AX, $0xe0
	JNE	loop
	VPTERNLOGD	$0xff, Z1, Z1, Z1
	VPTERNLOGD	$0xff, Z17, Z17, Z17
	KXNORW	K1, K1, K1
loop:
	MOVQ	mask+8(FP), AX
	MOVQ	AX, DX
	SHRQ	$32, DX
	XSAVE64	(DI)
	MOVQ	mask+8(FP), AX
	MOVQ	AX, DX
	SHRQ	$32, DX
	XRSTOR64	(DI)
	DECQ	BX
	JNZ	loop
	// Leave the registers the way code without wide vectors expects them.
	MOVQ	mask+8(FP), AX
	BTQ	$2, AX
	JCC	done
	VZEROALL
done:
	RET

// func interruptsOn() bool
TEXT ·interruptsOn(SB),NOSPLIT,$0-1
	PUSHFQ
	POPQ	AX
	SHRQ	$9, AX
	ANDQ	$1, AX
	MOVB	AX, ret+0(FP)
	RET

// func TriggerFault()
TEXT ·TriggerFault(SB),NOSPLIT,$0
	UD2
	RET

// func haltForever()
TEXT ·haltForever(SB),NOSPLIT|NOFRAME,$0
	CLI
halt:
	HLT
	JMP	halt

// func enterUser(r *Regs)
//
// Kernel stack while at ring 3, from the saved pointer upwards: MXCSR, flags,
// frame pointer, return address.
TEXT ·enterUser(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ	r+0(FP), DI
	PUSHQ	BP
	PUSHFQ
	SUBQ	$8, SP
	STMXCSR	(SP)
	CLI
	MOVQ	SP, cpuArea_kernelRSP(GS)
	MOVQ	DI, cpuArea_regs(GS)

	MOVQ	Regs_CR3(DI), AX
	TESTQ	AX, AX
	JZ	tables
	// Return without flushing the translation cache if the entry
	// does not flush it either (bit 63).
	MOVQ	CR3, BX
	MOVQ	AX, CX
	SHRQ	$63, CX
	SHLQ	$63, CX
	ORQ	CX, BX
	MOVQ	BX, cpuArea_kernelCR3(GS)
	MOVQ	AX, cpuArea_userCR3(GS)
	MOVQ	AX, CR3
tables:
	MOVQ	Regs_RBX(DI), BX
	MOVQ	Regs_RDX(DI), DX
	MOVQ	Regs_RSI(DI), SI
	MOVQ	Regs_RBP(DI), BP
	MOVQ	Regs_R8(DI), R8
	MOVQ	Regs_R9(DI), R9
	MOVQ	Regs_R10(DI), R10
	MOVQ	Regs_R12(DI), R12
	MOVQ	Regs_R13(DI), R13
	MOVQ	Regs_R14(DI), R14
	MOVQ	Regs_R15(DI), R15
	CMPQ	Regs_Sysret(DI), $0
	JNE	sysret

	PUSHQ	$const_UserData
	PUSHQ	Regs_RSP(DI)
	PUSHQ	Regs_RFLAGS(DI)
	PUSHQ	$const_UserCode
	PUSHQ	Regs_RIP(DI)
	MOVQ	Regs_RAX(DI), AX
	MOVQ	Regs_RCX(DI), CX
	MOVQ	Regs_R11(DI), R11
	MOVQ	Regs_RDI(DI), DI
	SWAPGS
	IRETQ

sysret:
	MOVQ	Regs_RAX(DI), AX
	MOVQ	Regs_RIP(DI), CX
	MOVQ	Regs_RFLAGS(DI), R11
	MOVQ	Regs_RSP(DI), SP
	MOVQ	Regs_RDI(DI), DI
	SWAPGS
	SYSRETQ

// System-call entry. The CPU has put the return address in RCX and the
// flags in R11, cleared the flags named in SFMASK and kept the stack
// pointer of ring 3.
TEXT syscallEntry<>(SB),NOSPLIT|NOFRAME,$0
	SWAPGS
	CMPQ	cpuArea_fastCount(GS), $0
	JE	save
	DECQ	cpuArea_fastCount(GS)
	JZ	save

	// Answered here: the measurement of the bare crossing.
	TESTQ	$const_fastSwitchCR3, cpuArea_fastFlags(GS)
	JZ	fastIBPB
	MOVQ	AX, cpuArea_scratch+0(GS)
	MOVQ	cpuArea_kernelCR3(GS), AX
	MOVQ	AX, CR3
	MOVQ	cpuArea_userCR3(GS), AX
	MOVQ	AX, CR3
	MOVQ	cpuArea_scratch+0(GS), AX
fastIBPB:
	TESTQ	$const_fastIBPB, cpuArea_fastFlags(GS)
	JZ	fastReturn
	MOVQ	AX, cpuArea_scratch+0(GS)
	MOVQ	CX, cpuArea_scratch+8(GS)
	MOVQ	DX, cpuArea_scratch+16(GS)
	MOVL	$0x49, CX
	MOVL	$1, AX
	XORL	DX, DX
	WRMSR
	MOVQ	cpuArea_scratch+0(GS), AX
	MOVQ	cpuArea_scratch+8(GS), CX
	MOVQ	cpuArea_scratch+16(GS), DX
fastReturn:
	SWAPGS
	SYSRETQ

save:
	MOVQ	AX, cpuArea_scratch+0(GS)
	MOVQ	cpuArea_regs(GS), AX
	MOVQ	BX, Regs_RBX(AX)
	MOVQ	CX, Regs_RCX(AX)
	MOVQ	DX, Regs_RDX(AX)
	MOVQ	SI, Regs_RSI(AX)
	MOVQ	DI, Regs_RDI(AX)
	MOVQ	BP, Regs_RBP(AX)
	MOVQ	R8, Regs_R8(AX)
	MOVQ	R9, Regs_R9(AX)
	MOVQ	R10, Regs_R10(AX)
	MOVQ	R11, Regs_R11(AX)
	MOVQ	R12, Regs_R12(AX)
	MOVQ	R13, Regs_R13(AX)
	MOVQ	R14, Regs_R14(AX)
	MOVQ	R15, Regs_R15(AX)
	MOVQ	CX, Regs_RIP(AX)
	MOVQ	R11, Regs_RFLAGS(AX)
	MOVQ	SP, Regs_RSP(AX)
	MOVQ	cpuArea_scratch+0(GS), BX
	MOVQ	BX, Regs_RAX(AX)
	MOVQ	$const_VectorSyscall, Regs_Vector(AX)
	MOVQ	$0, Regs_Error(AX)
	JMP	kernelReturn<>(SB)

// Back to the caller of enterUser. GS base is the kernel's and interrupts
// are off.
TEXT kernelReturn<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ	cpuArea_kernelCR3(GS), AX
	TESTQ	AX, AX
	JZ	stack
	MOVQ	AX, CR3
	MOVQ	$0, cpuArea_kernelCR3(GS)
stack:
	MOVQ	cpuArea_kernelRSP(GS), SP
	MOVQ	$0, cpuArea_regs(GS)
	MOVQ	$0, cpuArea_fastCount(GS)
	LDMXCSR	(SP)
	ADDQ	$8, SP
	POPFQ_RAW
	POPBP_RAW
	RET

// Exception stubs. The CPU pushes an error code for some vectors; the others
// push a zero so that excCommon always finds the same frame (see excFrame).
#define EXC(sym, n) TEXT sym(SB),NOSPLIT|NOFRAME,$0; PUSHQ $0; PUSHQ $n; JMP excCommon<>(SB)
#define EXCERR(sym, n) TEXT sym(SB),NOSPLIT|NOFRAME,$0; PUSHQ $n; JMP excCommon<>(SB)

EXC(exc0<>, 0)       // divide error
EXC(exc1<>, 1)       // debug
EXC(exc2<>, 2)       // non-maskable interrupt
EXC(exc3<>, 3)       // breakpoint
EXC(exc4<>, 4)       // overflow
EXC(exc5<>, 5)       // bound range
EXC(exc6<>, 6)       // invalid opcode
EXC(exc7<>, 7)       // device not available
EXCERR(exc8<>, 8)    // double fault
EXC(exc9<>, 9)
EXCERR(exc10<>, 10)  // invalid task state segment
EXCERR(exc11<>, 11)  // segment not present
EXCERR(exc12<>, 12)  // stack fault
EXCERR(exc13<>, 13)  // general protection
EXCERR(exc14<>, 14)  // page fault
EXC(exc15<>, 15)
EXC(exc16<>, 16)     // x87 floating point
EXCERR(exc17<>, 17)  // alignment check
EXC(exc18<>, 18)     // machine check
EXC(exc19<>, 19)     // SIMD floating point
EXC(exc20<>, 20)     // virtualization
EXCERR(exc21<>, 21)  // control protection
EXC(exc22<>, 22)
EXC(exc23<>, 23)
EXC(exc24<>, 24)
EXC(exc25<>, 25)
EXC(exc26<>, 26)
EXC(exc27<>, 27)
EXC(exc28<>, 28)     // hypervisor injection
EXCERR(exc29<>, 29)  // VMM communication
EXCERR(exc30<>, 30)  // security
EXC(exc31<>, 31)

DATA ·excTable+0(SB)/8, $exc0<>(SB)
DATA ·excTable+8(SB)/8, $exc1<>(SB)
DATA ·excTable+16(SB)/8, $exc2<>(SB)
DATA ·excTable+24(SB)/8, $exc3<>(SB)
DATA ·excTable+32(SB)/8, $exc4<>(SB)
DATA ·excTable+40(SB)/8, $exc5<>(SB)
DATA ·excTable+48(SB)/8, $exc6<>(SB)
DATA ·excTable+56(SB)/8, $exc7<>(SB)
DATA ·excTable+64(SB)/8, $exc8<>(SB)
DATA ·excTable+72(SB)/8, $exc9<>(SB)
DATA ·excTable+80(SB)/8, $exc10<>(SB)
DATA ·excTable+88(SB)/8, $exc11<>(SB)
DATA ·excTable+96(SB)/8, $exc12<>(SB)
DATA ·excTable+104(SB)/8, $exc13<>(SB)
DATA ·excTable+112(SB)/8, $exc14<>(SB)
DATA ·excTable+120(SB)/8, $exc15<>(SB)
DATA ·excTable+128(SB)/8, $exc16<>(SB)
DATA ·excTable+136(SB)/8, $exc17<>(SB)
DATA ·excTable+144(SB)/8, $exc18<>(SB)
DATA ·excTable+152(SB)/8, $exc19<>(SB)
DATA ·excTable+160(SB)/8, $exc20<>(SB)
DATA ·excTable+168(SB)/8, $exc21<>(SB)
DATA ·excTable+176(SB)/8, $exc22<>(SB)
DATA ·excTable+184(SB)/8, $exc23<>(SB)
DATA ·excTable+192(SB)/8, $exc24<>(SB)
DATA ·excTable+200(SB)/8, $exc25<>(SB)
DATA ·excTable+208(SB)/8, $exc26<>(SB)
DATA ·excTable+216(SB)/8, $exc27<>(SB)
DATA ·excTable+224(SB)/8, $exc28<>(SB)
DATA ·excTable+232(SB)/8, $exc29<>(SB)
DATA ·excTable+240(SB)/8, $exc30<>(SB)
DATA ·excTable+248(SB)/8, $exc31<>(SB)
GLOBL ·excTable(SB),RODATA,$256

// Stack on entry: vector, error code, RIP, CS, RFLAGS, RSP, SS.
TEXT excCommon<>(SB),NOSPLIT|NOFRAME,$0
	TESTQ	$3, 24(SP)
	JZ	kernel

	// From ring 3: hand the registers and the reason to the caller of
	// enterUser.
	SWAPGS
	PUSHQ	AX
	MOVQ	cpuArea_regs(GS), AX
	MOVQ	BX, Regs_RBX(AX)
	MOVQ	CX, Regs_RCX(AX)
	MOVQ	DX, Regs_RDX(AX)
	MOVQ	SI, Regs_RSI(AX)
	MOVQ	DI, Regs_RDI(AX)
	MOVQ	BP, Regs_RBP(AX)
	MOVQ	R8, Regs_R8(AX)
	MOVQ	R9, Regs_R9(AX)
	MOVQ	R10, Regs_R10(AX)
	MOVQ	R11, Regs_R11(AX)
	MOVQ	R12, Regs_R12(AX)
	MOVQ	R13, Regs_R13(AX)
	MOVQ	R14, Regs_R14(AX)
	MOVQ	R15, Regs_R15(AX)
	POPQ	BX
	MOVQ	BX, Regs_RAX(AX)
	MOVQ	0(SP), BX
	MOVQ	BX, Regs_Vector(AX)
	MOVQ	8(SP), BX
	MOVQ	BX, Regs_Error(AX)
	MOVQ	16(SP), BX
	MOVQ	BX, Regs_RIP(AX)
	MOVQ	32(SP), BX
	MOVQ	BX, Regs_RFLAGS(AX)
	MOVQ	40(SP), BX
	MOVQ	BX, Regs_RSP(AX)
	MOVQ	CR2, BX
	MOVQ	BX, Regs_CR2(AX)
	// The CPU loaded a null stack segment for the entry.
	MOVW	$const_KernelData, BX
	MOVW	BX, SS
	JMP	kernelReturn<>(SB)

kernel:
	MOVQ	SP, AX
	ANDQ	$~15, SP
	SUBQ	$16, SP
	MOVQ	AX, 0(SP)
	CALL	·kernelFault(SB)
	JMP	·haltForever(SB)
