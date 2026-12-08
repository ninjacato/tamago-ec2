//go:build tamago && amd64

#include "textflag.h"

// func currentG() uintptr
TEXT ·currentG(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ (TLS), AX
	MOVQ AX, ret+0(FP)
	RET

// func interruptsEnabled() bool
TEXT ·interruptsEnabled(SB),NOSPLIT,$0-1
	PUSHFQ
	POPQ AX
	SHRQ $9, AX
	ANDQ $1, AX
	MOVB AX, ret+0(FP)
	RET

// func haltUntilInterrupt()
//
// STI takes effect after the following instruction, so no interrupt can be
// delivered between enabling them and halting.
TEXT ·haltUntilInterrupt(SB),NOSPLIT|NOFRAME,$0
	STI
	HLT
	RET

// The idle timer only has to end the halt: acknowledge and return.
TEXT idleTimerTrampoline<>(SB),NOSPLIT|NOFRAME,$0
	PUSHQ AX
	MOVQ $0xFEE000B0, AX
	MOVL $0, (AX)
	POPQ AX
	IRETQ

TEXT ·idleTimerTrampolineAddr(SB),NOSPLIT,$0-8
	MOVQ $idleTimerTrampoline<>(SB), AX
	MOVQ AX, ret+0(FP)
	RET

// An exception on an AP is terminal: mark the serial log and stop the CPU.
TEXT apFault<>(SB),NOSPLIT|NOFRAME,$0
	CLI
	MOVW $0x3f8, DX
	MOVB $'!', AX
	OUTB
faultHalt:
	HLT
	JMP faultHalt

TEXT ·apFaultAddr(SB),NOSPLIT,$0-8
	MOVQ $apFault<>(SB), AX
	MOVQ AX, ret+0(FP)
	RET

// func wakeHaltedCPUs()
//
// Sends idleWakeVector to every CPU that is halting or halted and has not
// been sent one yet. Uses AX, BX, CX and DX. Interrupts are off while it
// runs because the interrupt command register is written in two halves and
// the ENA interrupt handler calls this too.
TEXT ·wakeHaltedCPUs(SB),NOSPLIT|NOFRAME,$0
	PUSHFQ
	CLI
	XORQ CX, CX
wakeLoop:
	CMPL CX, ·haltCount(SB)
	JAE wakeDone
	LEAQ ·haltState(SB), BX
	MOVL $1, AX // cpuHalting
	MOVL $2, DX // cpuWoken
	LOCK
	CMPXCHGL DX, (BX)(CX*4)
	JNE wakeNext
	LEAQ ·haltAPIC(SB), BX
	MOVL (BX)(CX*4), DX
	SHLL $24, DX
	MOVQ $0xFEE00310, BX // interrupt command register, destination
	MOVL DX, (BX)
	MOVQ $0xFEE00300, BX // vector, fixed delivery; the write sends it
	MOVL $0xF1, (BX)     // idleWakeVector
wakeNext:
	INCQ CX
	JMP wakeLoop
wakeDone:
	POPFQ
	RET

// func rdtsc() uint64
TEXT ·rdtsc(SB),NOSPLIT|NOFRAME,$0-8
	RDTSC
	SHLQ $32, DX
	ORQ DX, AX
	MOVQ AX, ret+0(FP)
	RET

// ENA TX and RX vectors: latch the pending flag for the idle hook, then
// acknowledge like any other vector. The CPU taking the interrupt delivers
// the wakeup from its idle hook. If it has not been there for a while it is
// busy running a goroutine, and a halted CPU is woken to deliver instead.
// While halted it counts as idle, because the interrupt has just ended the
// halt.
// The interrupt frame restores the flags.
TEXT ioTrampoline<>(SB),NOSPLIT|NOFRAME,$0
	MOVL $1, ·ioPending(SB)
	PUSHQ AX
	PUSHQ DX
	RDTSC
	SHLQ $32, DX
	ORQ DX, AX
	SUBQ ·bspIdleTSC(SB), AX
	CMPQ AX, ·idleGapTSC(SB)
	JLE ioAck // signed: see bspHalted
	PUSHQ BX
	PUSHQ CX
	CALL ·wakeHaltedCPUs(SB)
	POPQ CX
	POPQ BX
ioAck:
	POPQ DX
	POPQ AX
	JMP ·isrTrampoline(SB)

TEXT ·ioTrampolineAddr(SB),NOSPLIT,$0-8
	MOVQ $ioTrampoline<>(SB), AX
	MOVQ AX, ret+0(FP)
	RET
