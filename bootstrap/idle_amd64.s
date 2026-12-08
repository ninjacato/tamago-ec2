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

// ENA TX and RX vectors: latch the pending flag for the idle hook, then
// acknowledge like any other vector. A plain store leaves registers and
// flags untouched.
TEXT ioTrampoline<>(SB),NOSPLIT|NOFRAME,$0
	MOVL $1, ·ioPending(SB)
	JMP ·isrTrampoline(SB)

TEXT ·ioTrampolineAddr(SB),NOSPLIT,$0-8
	MOVQ $ioTrampoline<>(SB), AX
	MOVQ AX, ret+0(FP)
	RET
