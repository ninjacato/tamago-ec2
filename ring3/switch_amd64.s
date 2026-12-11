// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// The switch between ring 0 and ring 3.
//
// A thread at ring 3 may run on page tables that do not contain the kernel.
// What the CPU needs before the kernel's page tables are loaded again is
// kept in memory that every such set of tables maps as well, as supervisor
// pages: the code between entryStart and entryEnd in this file, the
// interrupt table, and the per-CPU areas with their descriptor tables and
// stacks (see Space.mapEntryArea). Nothing else may be touched while the
// other page tables are loaded: not the kernel stack, not a Go variable.

#include "go_asm.h"
#include "textflag.h"

#define SWAPGS   BYTE $0x0f; BYTE $0x01; BYTE $0xf8
#define SYSRETQ  BYTE $0x48; BYTE $0x0f; BYTE $0x07
#define SGDT_SP  BYTE $0x0f; BYTE $0x01; BYTE $0x04; BYTE $0x24

// Pops of values that another function pushed. Written as bytes because
// the assembler insists on balanced pushes and pops within one function.
#define POPFQ_RAW  BYTE $0x9d
#define POPBP_RAW  BYTE $0x5d
#define POPAX_RAW  BYTE $0x58
#define POPSP_RAW  BYTE $0x5c

// Stores every general register but RAX in the Regs that AX points to.
#define SAVE_REGS \
	MOVQ	BX, Regs_RBX(AX); \
	MOVQ	CX, Regs_RCX(AX); \
	MOVQ	DX, Regs_RDX(AX); \
	MOVQ	SI, Regs_RSI(AX); \
	MOVQ	DI, Regs_RDI(AX); \
	MOVQ	BP, Regs_RBP(AX); \
	MOVQ	R8, Regs_R8(AX); \
	MOVQ	R9, Regs_R9(AX); \
	MOVQ	R10, Regs_R10(AX); \
	MOVQ	R11, Regs_R11(AX); \
	MOVQ	R12, Regs_R12(AX); \
	MOVQ	R13, Regs_R13(AX); \
	MOVQ	R14, Regs_R14(AX); \
	MOVQ	R15, Regs_R15(AX)

// Loads the registers that neither return path needs for itself from the
// Regs that DI points to.
#define LOAD_REGS \
	MOVQ	Regs_RBX(DI), BX; \
	MOVQ	Regs_RDX(DI), DX; \
	MOVQ	Regs_RSI(DI), SI; \
	MOVQ	Regs_RBP(DI), BP; \
	MOVQ	Regs_R8(DI), R8; \
	MOVQ	Regs_R9(DI), R9; \
	MOVQ	Regs_R10(DI), R10; \
	MOVQ	Regs_R12(DI), R12; \
	MOVQ	Regs_R13(DI), R13; \
	MOVQ	Regs_R14(DI), R14; \
	MOVQ	Regs_R15(DI), R15

// With the kernel's GS base but still the registers and page tables of
// ring 3: load the kernel's page tables, then point AX at the Regs of the
// stay. The value AX had is left in the first scratch slot.
#define TO_KERNEL \
	MOVQ	AX, cpuState_scratch+0(GS); \
	MOVQ	cpuState_kernelCR3(GS), AX; \
	TESTQ	AX, AX; \
	JZ	2(PC); \
	MOVQ	AX, CR3; \
	MOVQ	cpuState_regs(GS), AX

// Saves the x87 and SSE registers of a thread whose stay was cut short.
// A stay that ends in a system call does not need them saved: the caller
// of a system call does not expect them to survive.
#define SAVE_FP \
	TESTQ	$const_regsThread, Regs_Flags(AX); \
	JZ	4(PC); \
	MOVQ	Regs_FP(AX), BX; \
	FXSAVE64	(BX); \
	MOVQ	$1, Regs_FPSaved(AX)

TEXT entryStart<>(SB),NOSPLIT|NOFRAME,$0
	BYTE	$0xcc

// func enterUser(r *Regs)
//
// Kernel stack while at ring 3, from the saved pointer upwards: MXCSR, flags,
// frame pointer, return address.
TEXT enter<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ	BP
	PUSHFQ
	SUBQ	$8, SP
	STMXCSR	(SP)
	CLI
	MOVQ	SP, cpuState_kernelRSP(GS)
	MOVQ	DI, cpuState_regs(GS)
	MOVL	$1, cpuState_inUser(GS)

	TESTQ	$const_regsThread, Regs_Flags(DI)
	JZ	tables
	// The thread pointer. The kernel's is the runtime's, so no Go code
	// may run until kernelReturn has put it back.
	RDFSBASEQ	AX
	MOVQ	AX, cpuState_kernelFS(GS)
	MOVQ	Regs_FSBase(DI), AX
	WRFSBASEQ	AX
	MOVQ	Regs_FP(DI), AX
	CMPQ	Regs_FPSaved(DI), $0
	JE	cleanfp
	FXRSTOR64	(AX)
	MOVQ	$0, Regs_FPSaved(DI)
	JMP	tables
cleanfp:
	// After a system call: nothing of the thread's to restore, but the
	// registers must not carry kernel data out. The x87 registers are
	// left alone: the kernel does not use them, so they can only hold
	// what a thread of the same service left there. With more than one
	// service they have to be cleared as well.
	PXOR	X0, X0
	PXOR	X1, X1
	PXOR	X2, X2
	PXOR	X3, X3
	PXOR	X4, X4
	PXOR	X5, X5
	PXOR	X6, X6
	PXOR	X7, X7
	PXOR	X8, X8
	PXOR	X9, X9
	PXOR	X10, X10
	PXOR	X11, X11
	PXOR	X12, X12
	PXOR	X13, X13
	PXOR	X14, X14
	PXOR	X15, X15
	LDMXCSR	Regs_MXCSR(DI)

tables:
	MOVQ	Regs_CR3(DI), AX
	MOVQ	AX, cpuState_userCR3(GS)
	TESTQ	AX, AX
	JZ	frame
	MOVQ	CR3, BX
	ORQ	cpuState_noFlush(GS), BX
	MOVQ	BX, cpuState_kernelCR3(GS)

frame:
	// The last instructions run on the other page tables, so what they
	// pop must be on a stack those tables map.
	MOVQ	cpuState_intTop(GS), SP
	CMPQ	Regs_Sysret(DI), $0
	JNE	sysret

	PUSHQ	$const_UserData
	PUSHQ	Regs_RSP(DI)
	PUSHQ	Regs_RFLAGS(DI)
	PUSHQ	$const_UserCode
	PUSHQ	Regs_RIP(DI)
	PUSHQ	Regs_RAX(DI)
	MOVQ	Regs_RCX(DI), CX
	MOVQ	Regs_R11(DI), R11
	LOAD_REGS
	MOVQ	cpuState_userCR3(GS), AX
	MOVQ	Regs_RDI(DI), DI
	SWAPGS
	TESTQ	AX, AX
	JZ	iret
	MOVQ	AX, CR3
iret:
	POPAX_RAW
	IRETQ

sysret:
	PUSHQ	Regs_RSP(DI)
	PUSHQ	Regs_RAX(DI)
	MOVQ	Regs_RIP(DI), CX
	MOVQ	Regs_RFLAGS(DI), R11
	LOAD_REGS
	MOVQ	cpuState_userCR3(GS), AX
	MOVQ	Regs_RDI(DI), DI
	SWAPGS
	TESTQ	AX, AX
	JZ	sysretq
	MOVQ	AX, CR3
sysretq:
	POPAX_RAW
	POPSP_RAW
	SYSRETQ

// System-call entry. The CPU has put the return address in RCX and the
// flags in R11, cleared the flags named in SFMASK and kept the stack
// pointer, the GS base and the page tables of ring 3.
TEXT syscallEntry<>(SB),NOSPLIT|NOFRAME,$0
	SWAPGS
	CMPQ	cpuState_fastCount(GS), $0
	JE	save
	DECQ	cpuState_fastCount(GS)
	JZ	save

	// Answered here: the measurement of the bare crossing.
	TESTQ	$const_fastSwitchCR3, cpuState_fastFlags(GS)
	JZ	fastIBPB
	MOVQ	AX, cpuState_scratch+0(GS)
	MOVQ	cpuState_kernelCR3(GS), AX
	MOVQ	AX, CR3
	MOVQ	cpuState_userCR3(GS), AX
	MOVQ	AX, CR3
	MOVQ	cpuState_scratch+0(GS), AX
fastIBPB:
	TESTQ	$const_fastIBPB, cpuState_fastFlags(GS)
	JZ	fastReturn
	MOVQ	AX, cpuState_scratch+0(GS)
	MOVQ	CX, cpuState_scratch+8(GS)
	MOVQ	DX, cpuState_scratch+16(GS)
	MOVL	$0x49, CX
	MOVL	$1, AX
	XORL	DX, DX
	WRMSR
	MOVQ	cpuState_scratch+0(GS), AX
	MOVQ	cpuState_scratch+8(GS), CX
	MOVQ	cpuState_scratch+16(GS), DX
fastReturn:
	SWAPGS
	SYSRETQ

save:
	TO_KERNEL
	SAVE_REGS
	MOVQ	CX, Regs_RIP(AX)
	MOVQ	R11, Regs_RFLAGS(AX)
	MOVQ	SP, Regs_RSP(AX)
	MOVQ	cpuState_scratch+0(GS), BX
	MOVQ	BX, Regs_RAX(AX)
	MOVQ	$const_VectorSyscall, Regs_Vector(AX)
	MOVQ	$0, Regs_Error(AX)
	JMP	kernelReturn<>(SB)

// Back to the caller of enterUser. The GS base and the page tables are the
// kernel's and interrupts are off.
TEXT kernelReturn<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ	cpuState_regs(GS), AX
	TESTQ	$const_regsThread, Regs_Flags(AX)
	JZ	stack
	RDFSBASEQ	BX
	MOVQ	BX, Regs_FSBase(AX)
	MOVQ	cpuState_kernelFS(GS), BX
	WRFSBASEQ	BX
	CMPQ	Regs_FPSaved(AX), $0
	JNE	stack
	STMXCSR	Regs_MXCSR(AX)
stack:
	MOVQ	cpuState_kernelRSP(GS), SP
	MOVQ	$0, cpuState_kernelCR3(GS)
	MOVQ	$0, cpuState_regs(GS)
	MOVQ	$0, cpuState_fastCount(GS)
	MOVL	$0, cpuState_inUser(GS)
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
	// A double fault or a machine check is not the thread's doing.
	CMPQ	0(SP), $8
	JEQ	kernel
	CMPQ	0(SP), $18
	JEQ	kernel

	// From ring 3: hand the registers and the reason to the caller of
	// enterUser.
	SWAPGS
	TO_KERNEL
	SAVE_REGS
	MOVQ	cpuState_scratch+0(GS), BX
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
	SAVE_FP
	// The CPU loaded a null stack segment for the entry.
	MOVW	$const_KernelData, BX
	MOVW	BX, SS
	JMP	kernelReturn<>(SB)

kernel:
	// Nothing is known about the state: the exception may have hit the
	// few instructions that run with the GS base or the page tables of
	// ring 3. The descriptor table is this CPU's in either case, and it
	// lies in the per-CPU area, which names the kernel's page tables.
	SUBQ	$16, SP
	SGDT_SP
	MOVQ	2(SP), AX
	ADDQ	$16, SP
	MOVQ	(cpuState_kernelRoot-cpuState_gdt)(AX), BX
	TESTQ	BX, BX
	JZ	report
	MOVQ	CR3, CX
	ANDQ	$~0xfff, CX
	CMPQ	CX, BX
	JEQ	report
	MOVQ	BX, CR3
report:
	MOVQ	SP, AX
	ANDQ	$~15, SP
	SUBQ	$16, SP
	MOVQ	AX, 0(SP)
	CALL	·kernelFault(SB)
	JMP	·haltForever(SB)

// Stubs for the interrupt vectors 32 to 255, 16 bytes apart: push the
// vector (as a 32-bit immediate, so that every stub has the same length)
// and continue in intCommon.
#define ISTUB(n) PCALIGN $16; BYTE $0x68; LONG $n; JMP intCommon<>(SB)
#define ISTUB8(n) ISTUB(n); ISTUB(n+1); ISTUB(n+2); ISTUB(n+3); ISTUB(n+4); ISTUB(n+5); ISTUB(n+6); ISTUB(n+7)
#define ISTUB32(n) ISTUB8(n); ISTUB8(n+8); ISTUB8(n+16); ISTUB8(n+24)

TEXT intStubs<>(SB),NOSPLIT|NOFRAME,$0
	ISTUB32(32)
	ISTUB32(64)
	ISTUB32(96)
	ISTUB32(128)
	ISTUB32(160)
	ISTUB32(192)
	ISTUB32(224)

// Stack on entry: vector, RIP, CS, RFLAGS, RSP, SS.
TEXT intCommon<>(SB),NOSPLIT|NOFRAME,$0
	TESTQ	$3, 16(SP)
	JZ	kernel
	JMP	intUser<>(SB)
kernel:
	// At ring 0: continue in the handler registered for the vector, with
	// the frame the CPU pushed on top of the stack and every register as
	// it was. Handlers end in IRETQ.
	PUSHQ	AX
	PUSHQ	BX
	MOVQ	16(SP), AX
	MOVQ	$·intHandlers(SB), BX
	MOVQ	(BX)(AX*8), AX
	MOVQ	AX, 16(SP)
	POPQ	BX
	POPQ	AX
	RET

// An interrupt that arrived at ring 3 ends the stay: the registers go to
// the caller of enterUser, the handler runs as if the interrupt had arrived
// at ring 0, and the caller decides when the thread continues.
TEXT intUser<>(SB),NOSPLIT|NOFRAME,$0
	SWAPGS
	TO_KERNEL
	SAVE_REGS
	MOVQ	cpuState_scratch+0(GS), BX
	MOVQ	BX, Regs_RAX(AX)
	MOVQ	0(SP), BX
	MOVQ	BX, Regs_Vector(AX)
	MOVQ	$0, Regs_Error(AX)
	MOVQ	8(SP), BX
	MOVQ	BX, Regs_RIP(AX)
	MOVQ	24(SP), BX
	MOVQ	BX, Regs_RFLAGS(AX)
	MOVQ	32(SP), BX
	MOVQ	BX, Regs_RSP(AX)
	SAVE_FP

	MOVQ	0(SP), BX
	MOVQ	$·intHandlers(SB), CX
	MOVQ	(CX)(BX*8), BX
	// A frame that brings the handler's IRETQ to intDone at ring 0 with
	// interrupts off.
	MOVW	$const_KernelData, CX
	MOVW	CX, SS
	MOVQ	SP, DX
	PUSHQ	$const_KernelData
	PUSHQ	DX
	PUSHQ	$2
	PUSHQ	$const_KernelCode
	MOVQ	$intDone<>(SB), CX
	PUSHQ	CX
	JMP	BX

TEXT intDone<>(SB),NOSPLIT|NOFRAME,$0
	JMP	kernelReturn<>(SB)

TEXT entryEnd<>(SB),NOSPLIT|NOFRAME,$0
	BYTE	$0xcc

// Handlers for vectors nobody registered one for: acknowledge and return.
// The spurious vector of the interrupt controller must not be acknowledged.
TEXT intAck<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ	AX
	MOVQ	$0xFEE000B0, AX
	MOVL	$0, (AX)
	POPQ	AX
	IRETQ

TEXT intIgnore<>(SB),NOSPLIT|NOFRAME,$0
	IRETQ

// func enterUser(r *Regs)
//
// The linker places a function with a global name where it likes, so the
// work is done by enter<>, which lies among the entry code.
TEXT ·enterUser(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ	r+0(FP), DI
	JMP	enter<>(SB)

// func entryAddrs(a *[12]uintptr)
//
// The addresses the page tables of ring 3 and the interrupt table need.
TEXT ·entryAddrs(SB),NOSPLIT,$0-8
	MOVQ	a+0(FP), DI
	MOVQ	$entryStart<>(SB), AX
	MOVQ	AX, 0(DI)
	MOVQ	$entryEnd<>(SB), AX
	MOVQ	AX, 8(DI)
	MOVQ	$enter<>(SB), AX
	MOVQ	AX, 16(DI)
	MOVQ	$syscallEntry<>(SB), AX
	MOVQ	AX, 24(DI)
	MOVQ	$kernelReturn<>(SB), AX
	MOVQ	AX, 32(DI)
	MOVQ	$excCommon<>(SB), AX
	MOVQ	AX, 40(DI)
	MOVQ	$intStubs<>(SB), AX
	MOVQ	AX, 48(DI)
	MOVQ	$intCommon<>(SB), AX
	MOVQ	AX, 56(DI)
	MOVQ	$intUser<>(SB), AX
	MOVQ	AX, 64(DI)
	MOVQ	$intDone<>(SB), AX
	MOVQ	AX, 72(DI)
	MOVQ	$intAck<>(SB), AX
	MOVQ	AX, 80(DI)
	MOVQ	$intIgnore<>(SB), AX
	MOVQ	AX, 88(DI)
	RET

// func sendIPI(apicID, vector uint32)
//
// Interrupts are off while it runs because the interrupt command register
// is written in two halves and interrupt handlers send too.
TEXT ·sendIPI(SB),NOSPLIT,$0-8
	MOVL	apicID+0(FP), DX
	MOVL	vector+4(FP), CX
	PUSHFQ
	CLI
	SHLL	$24, DX
	MOVQ	$0xFEE00310, BX
	MOVL	DX, (BX)
	MOVQ	$0xFEE00300, BX
	MOVL	CX, (BX)
	POPFQ
	RET

// func lidt(idtr *[10]byte)
TEXT ·lidt(SB),NOSPLIT,$0-8
	MOVQ	idtr+0(FP), AX
	LIDT	(AX)
	RET
