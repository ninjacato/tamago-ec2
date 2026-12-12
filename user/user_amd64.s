// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "textflag.h"

// See package abi.
#define INFO_ADDR        0x8000001000
#define INFO_RAM_START   0x08
#define INFO_RAM_SIZE    0x10
#define INFO_TIME_MULT   0x20
#define INFO_TIME_OFFSET 0x28

#define SYS_write          1
#define SYS_exit           2
#define SYS_thread_create  3
#define SYS_thread_exit    4
#define SYS_wait           5
#define SYS_wake           6
#define SYS_random         7
#define SYS_thread_pointer 158
#define SET_FS             0x1002

// The first instruction of the service. The kernel has mapped the memory
// and described it in the information page; no register holds anything.
TEXT cpuinit(SB),NOSPLIT|NOFRAME,$0
	MOVQ	$INFO_ADDR, BX
	MOVQ	INFO_RAM_START(BX), AX
	MOVQ	AX, runtime∕goos·RamStart(SB)
	MOVQ	INFO_RAM_SIZE(BX), CX
	MOVQ	CX, runtime∕goos·RamSize(SB)

	// The first thread's stack is the top of the memory.
	ADDQ	CX, AX
	SUBQ	runtime∕goos·RamStackOffset(SB), AX
	MOVQ	AX, SP
	JMP	_rt0_tamago_start(SB)

// func clock() int64
TEXT ·clock(SB),NOSPLIT,$0-8
	RDTSC
	SHLQ	$32, DX
	ORQ	DX, AX
	MOVQ	$INFO_ADDR, BX
	CVTSQ2SD	AX, X0
	MULSD	INFO_TIME_MULT(BX), X0
	CVTTSD2SQ	X0, AX
	ADDQ	INFO_TIME_OFFSET(BX), AX
	MOVQ	AX, ret+0(FP)
	RET

// func infoWord(offset uintptr) uint64
TEXT ·infoWord(SB),NOSPLIT,$0-16
	MOVQ	offset+0(FP), AX
	MOVQ	$INFO_ADDR, BX
	MOVQ	(BX)(AX*1), AX
	MOVQ	AX, ret+8(FP)
	RET

// func currentG() uintptr
TEXT ·currentG(SB),NOSPLIT,$0-8
	MOVQ	(TLS), AX
	MOVQ	AX, ret+0(FP)
	RET

// func sysWrite(buf *byte, n int)
TEXT ·sysWrite(SB),NOSPLIT,$0-16
	MOVQ	buf+0(FP), DI
	MOVQ	n+8(FP), SI
	MOVL	$SYS_write, AX
	SYSCALL
	RET

// func sysExit(code int32)
TEXT ·sysExit(SB),NOSPLIT,$0-4
	MOVL	code+0(FP), DI
	MOVL	$SYS_exit, AX
	SYSCALL
	JMP	-2(PC)	// not reached

// func sysWait(ns int64, seen uint32)
TEXT ·sysWait(SB),NOSPLIT,$0-12
	MOVQ	ns+0(FP), DI
	MOVL	seen+8(FP), SI
	MOVL	$SYS_wait, AX
	SYSCALL
	RET

// func Syscall(nr, a, b, c uintptr) uintptr
TEXT ·Syscall(SB),NOSPLIT,$0-40
	MOVQ	nr+0(FP), AX
	MOVQ	a+8(FP), DI
	MOVQ	b+16(FP), SI
	MOVQ	c+24(FP), DX
	SYSCALL
	MOVQ	AX, ret+32(FP)
	RET

// func sysWake()
TEXT ·sysWake(SB),NOSPLIT,$0
	MOVL	$SYS_wake, AX
	SYSCALL
	RET

// func sysRandom(buf *byte, n int)
TEXT ·sysRandom(SB),NOSPLIT,$0-16
	MOVQ	buf+0(FP), DI
	MOVQ	n+8(FP), SI
	MOVL	$SYS_random, AX
	SYSCALL
	RET

// func sysThreadCreate(a, b, c unsafe.Pointer) int
TEXT ·sysThreadCreate(SB),NOSPLIT,$0-32
	MOVQ	$threadStart<>(SB), DI
	MOVQ	a+0(FP), SI
	MOVQ	b+8(FP), DX
	MOVQ	c+16(FP), R10
	MOVL	$SYS_thread_create, AX
	SYSCALL
	MOVQ	AX, ret+24(FP)
	RET

// A new thread starts here with the top of a spare stack in RDI, its g0 in
// RSI and the runtime's thread function in RDX. It has no stack yet.
TEXT threadStart<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ	SI, R14		// g
	MOVQ	DX, R12
	// The runtime reads g at -8(FS). Keep it in the top word of the
	// spare stack, which nothing else uses.
	MOVQ	SI, -16(DI)
	LEAQ	-8(DI), SI
	MOVQ	$SET_FS, DI
	MOVL	$SYS_thread_pointer, AX
	SYSCALL
	// g0's stack: g begins with the bounds of its stack, lo and hi.
	MOVQ	8(R14), SP
	ANDQ	$~15, SP
	XORL	BP, BP
	XORPS	X15, X15
	CALL	R12
	MOVL	$SYS_thread_exit, AX
	SYSCALL
	JMP	-2(PC)	// not reached
