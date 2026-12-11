// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "go_asm.h"
#include "textflag.h"


// A pop of a value that another function pushed. Written as a byte because
// the assembler insists on balanced pushes and pops within one function.
#define POPFQ_RAW  BYTE $0x9d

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
	MOVQ	cpuState_self(GS), AX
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

// func imageBounds(b *[5]uintptr)
//
// Parts of the kernel's image, from symbols the linker defines: start and
// end of the code, start of the constants, the highest known end of a
// read-only part, and the start of the data without pointers.
TEXT ·imageBounds(SB),NOSPLIT,$0-8
	MOVQ	b+0(FP), DI
	MOVQ	$runtime·text(SB), AX
	MOVQ	AX, 0(DI)
	MOVQ	$runtime·etext(SB), AX
	MOVQ	AX, 8(DI)
	MOVQ	$runtime·rodata(SB), AX
	MOVQ	AX, 16(DI)
	MOVQ	$runtime·erodata(SB), AX
	MOVQ	$runtime·epclntab(SB), BX
	CMPQ	BX, AX
	CMOVQHI	BX, AX
	MOVQ	AX, 24(DI)
	MOVQ	$runtime·noptrdata(SB), AX
	MOVQ	AX, 32(DI)
	RET

// func writeCR3(v uint64)
TEXT ·writeCR3(SB),NOSPLIT,$0-8
	MOVQ	v+0(FP), AX
	MOVQ	AX, CR3
	RET

// func writeCR0(v uint64)
TEXT ·writeCR0(SB),NOSPLIT,$0-8
	MOVQ	v+0(FP), AX
	MOVQ	AX, CR0
	RET

// func invlpg(addr uintptr)
TEXT ·invlpg(SB),NOSPLIT,$0-8
	MOVQ	addr+0(FP), AX
	INVLPG	(AX)
	RET

// func clearBreakpoints()
//
// Disables the four hardware breakpoints of the calling CPU.
TEXT ·clearBreakpoints(SB),NOSPLIT,$0
	MOVQ	$0x400, AX
	MOVQ	AX, DR7
	RET
