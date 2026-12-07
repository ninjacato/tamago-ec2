// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "textflag.h"

// Minimal MSI-X interrupt service routine.
// The device doesn't care what the CPU does with its vectors — it only
// cares that the APIC ACKs the interrupt (via LAPIC.EOI). So the ISR
// just writes 0 to the LAPIC EOI register (BSP LAPIC_BASE + 0xB0 =
// 0xFEE000B0) and returns via IRETQ. One ISR handles all vectors we
// care about.

// func isrTrampoline()
//
// Entry stack (x86_64 interrupt without error code):
//   RSP+0  : RIP
//   RSP+8  : CS
//   RSP+16 : RFLAGS
//   RSP+24 : RSP
//   RSP+32 : SS
//
// Minimum viable ISR: bump isrHits counter (so driver can tell the ISR
// fired), write 0 to LAPIC EOI (0xFEE000B0) so the LAPIC lowers the
// in-service bit for this vector and will deliver the next one, and
// IRETQ. Preserves RAX by save/restore.
TEXT ·isrTrampoline(SB),NOSPLIT|NOFRAME,$0
	PUSHQ	AX
	INCQ	·isrHits(SB)
	MOVQ	$0xFEE000B0, AX
	MOVL	$0, (AX)
	POPQ	AX
	IRETQ

// func idt_lidt(ptr uintptr)
// Loads IDT from 10-byte pointer at DI.
TEXT ·idt_lidt(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ	ptr+0(FP), AX
	LIDT	(AX)
	RET

// func readCS() uint16
TEXT ·readCS(SB),NOSPLIT|NOFRAME,$0-2
	XORQ	AX, AX
	MOVW	CS, AX
	MOVW	AX, ret+0(FP)
	RET

// func isrTrampolineAddr() uintptr
// Returns the raw abi0 address of isrTrampoline for installation in
// the IDT. Using *(*uintptr)(&f) on a Go function value goes through
// the wrong ABI (abiinternal) and won't match the asm's entry point.
TEXT ·isrTrampolineAddr(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ	$·isrTrampoline(SB), AX
	MOVQ	AX, ret+0(FP)
	RET

// func maskPIC()
// Mask all IRQs at both the master and slave 8259 PIC so legacy
// interrupts don't fire into our IDT at vectors we haven't set up.
TEXT ·maskPIC(SB),NOSPLIT|NOFRAME,$0
	MOVL	$0xff, AX
	MOVL	$0x21, DX             // master PIC IMR
	OUTB
	MOVL	$0xff, AX
	MOVL	$0xa1, DX             // slave PIC IMR
	OUTB
	RET

// func cli()
TEXT ·cli(SB),NOSPLIT|NOFRAME,$0
	CLI
	RET

// func sti()
TEXT ·sti(SB),NOSPLIT|NOFRAME,$0
	STI
	RET

TEXT ·spuriousAddr(SB),NOSPLIT,$0-8
	MOVQ $spurious<>(SB),AX
	MOVQ AX,ret+0(FP)
	RET
TEXT spurious<>(SB),NOSPLIT|NOFRAME,$0
	IRETQ
