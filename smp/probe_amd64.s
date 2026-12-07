//go:build tamago && amd64

#include "textflag.h"

// Neither worker can yield or finish until its peer is inside the same
// assembly routine. Each samples its hardware APIC ID inside that window.
TEXT ·rendezvous(SB),NOSPLIT|NOFRAME,$0-28
	MOVQ own+0(FP),SI
	MOVQ peer+8(FP),DI
	MOVQ budget+16(FP),R8
	RDTSC
	SHLQ $32,DX
	ORQ DX,AX
	ADDQ AX,R8
	MOVL $1,AX
	XCHGL AX,(SI)
wait:
	RDTSC
	SHLQ $32,DX
	ORQ DX,AX
	CMPQ AX,R8
	JAE timeout
	PAUSE
	CMPL (DI),$1
	JB wait
	MOVL $1,AX
	CPUID
	SHRL $24,BX
	MOVL BX,ret+24(FP)
	MOVL $2,AX
	XCHGL AX,(SI)
ack:
	RDTSC
	SHLQ $32,DX
	ORQ DX,AX
	CMPQ AX,R8
	JAE timeout
	PAUSE
	CMPL (DI),$2
	JB ack
	RET
timeout:
	MOVL $-1,ret+24(FP)
	RET
