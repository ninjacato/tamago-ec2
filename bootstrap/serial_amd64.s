// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "textflag.h"

// func outb(port uint16, v uint8)
TEXT ·outb(SB),NOSPLIT,$0-3
	MOVW  port+0(FP), DX
	MOVB  v+2(FP), AX
	OUTB
	RET

// func inb(port uint16) uint8
TEXT ·inb(SB),NOSPLIT,$0-9
	MOVW  port+0(FP), DX
	INB
	MOVB  AX, ret+8(FP)
	RET

// The runtime can write on g0 or with no P. Serialize whole writes without
// allocating, calling Go, or taking a scheduler lock. IRQ handlers never log.
GLOBL uartLock<>(SB),NOPTR,$4
TEXT ·writeCOM1(SB),NOSPLIT|NOFRAME,$0-28
	MOVQ data+8(FP),SI
	MOVL count+16(FP),CX
lock:
	MOVL $1,AX
	XCHGL AX,uartLock<>(SB)
	TESTL AX,AX
	JZ next
	PAUSE
	JMP lock
next:
	TESTL CX,CX
	JLE done
	MOVB (SI),BL
	INCQ SI
	DECL CX
	CMPB BL,$10
	JNE send
cr:
	MOVW $0x3fd,DX
	INB
	TESTB $32,AL
	JZ cr
	MOVW $0x3f8,DX
	MOVB $13,AL
	OUTB
send:
	MOVW $0x3fd,DX
	INB
	TESTB $32,AL
	JZ send
	MOVW $0x3f8,DX
	MOVB BL,AL
	OUTB
	JMP next
done:
	MOVL $0,uartLock<>(SB)
	MOVL count+16(FP),AX
	MOVL AX,ret+24(FP)
	RET
