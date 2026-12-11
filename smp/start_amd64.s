//go:build tamago && amd64

#include "textflag.h"
#include "go_asm.h"

// Fixed offsets within the allocated SIPI page, addressed relative to CS
// until the far jump. The BSP supplies its own paging and segment state.
#define CR4OFF 0x100
#define CR3OFF 0x104
#define EFEROFF 0x108
#define CR0OFF 0x10c
#define GDTROFF 0x110
#define FAROFF 0x120
#define XCR0OFF 0x128
#define PATOFF 0x130
#define GDTOFF 0x140
#define IDTROFF 0x160
#define IDTOFF 0x180

TEXT ·preparePage(SB),NOSPLIT|NOFRAME,$0-9
	MOVQ page+0(FP), DI
	MOVB $0, ret+8(FP)
	MOVQ CR3, AX
	MOVQ AX, DX
	SHRQ $32, DX
	JNZ unsupported
	MOVL AX, CR3OFF(DI)
	MOVQ CR4, AX
	BTL $17, AX // PCIDE requires entering long mode before setting the bit
	JCS unsupported
	MOVL AX, CR4OFF(DI)
	BTL $18, AX
	JCC noxsave
	XORL CX,CX
	XGETBV
	MOVL AX,XCR0OFF(DI)
	MOVL DX,XCR0OFF+4(DI)
noxsave:
	// Each AP loads our GDT. Its flat code/data descriptors remain valid
	// after ExitBootServices and are shared read-only by all APs.
	MOVQ $0,GDTOFF(DI)
	MOVQ $0x00af9b000000ffff,AX
	MOVQ AX,GDTOFF+8(DI)
	MOVQ $0x00cf93000000ffff,AX
	MOVQ AX,GDTOFF+16(DI)
	MOVW $23,GDTROFF(DI)
	LEAQ GDTOFF(DI),AX
	MOVL AX,GDTROFF+2(DI)
	// Exceptions on an AP before an OS interrupt layer is installed
	// are terminal. Provide valid gates for exceptions, including NMI.
	MOVW $(32*16-1),IDTROFF(DI)
	LEAQ IDTOFF(DI),BX
	MOVQ BX,IDTROFF+2(DI)
	MOVQ $apFault<>(SB),AX
	MOVQ AX,DX
	SHRQ $16,DX
	MOVQ $32,CX
gate:
	MOVW AX,(BX)
	MOVW $8,2(BX)
	MOVW $0x8e00,4(BX)
	MOVW DX,6(BX)
	MOVQ $0,8(BX) // the pinned image's text and far entry fit in 32 bits
	ADDQ $16,BX
	LOOP gate
	MOVQ $apEntry<>(SB), AX
	MOVQ AX, DX
	SHRQ $32, DX
	JNZ unsupported
	MOVL AX,FAROFF(DI)
	MOVW $8,FAROFF+4(DI)
	MOVQ CR0,AX
	MOVL AX,CR0OFF(DI)
	MOVL $0xc0000080,CX
	RDMSR
	ANDL $~(1<<10),AX // LMA is read-only
	MOVL AX,EFEROFF(DI)
	MOVL $0x277,CX // IA32_PAT must match the BSP for shared MMIO mappings
	RDMSR
	MOVL AX,PATOFF(DI)
	MOVL DX,PATOFF+4(DI)
	LEAQ realEntry<>(SB),SI
	MOVQ $CR4OFF,CX // copy the real-mode code area, up to the parameter block
	CLD
	REP; MOVSB
	MOVB $1,ret+8(FP)
unsupported:
	RET

// func refreshPage(page uintptr) bool
//
// Stores the page tables and the EFER value of the calling CPU in the
// prepared page again, for a caller that changed them after preparePage.
TEXT ·refreshPage(SB),NOSPLIT|NOFRAME,$0-9
	MOVQ page+0(FP), DI
	MOVB $0, ret+8(FP)
	MOVQ CR3, AX
	MOVQ AX, DX
	SHRQ $32, DX
	JNZ refused
	MOVL AX, CR3OFF(DI)
	MOVL $0xc0000080,CX
	RDMSR
	ANDL $~(1<<10),AX // LMA is read-only
	MOVL AX,EFEROFF(DI)
	MOVB $1, ret+8(FP)
refused:
	RET

// SIPI enters with CS.base = vector << 12, IP = 0, no usable stack.
// 0x66 A1 iw is MOV EAX, moffs16 in 16-bit mode.
#define LOAD_EAX(off) BYTE $0x66; BYTE $0xa1; WORD $off
TEXT realEntry<>(SB),NOSPLIT|NOFRAME,$0
	CLI
	BYTE $0x8c; BYTE $0xc8 // mov ax,cs
	BYTE $0x8e; BYTE $0xd8 // mov ds,ax
	BYTE $0x66; BYTE $0xb9; LONG $0x277 // set PAT before enabling paging/caches
	LOAD_EAX(PATOFF)
	BYTE $0x66; BYTE $0x8b; BYTE $0x16; WORD $(PATOFF+4) // mov edx,[disp16]
	WRMSR
	LOAD_EAX(CR4OFF)
	BYTE $0x0f; BYTE $0x22; BYTE $0xe0 // mov cr4,eax
	LOAD_EAX(CR3OFF)
	BYTE $0x0f; BYTE $0x22; BYTE $0xd8 // mov cr3,eax
	BYTE $0x66; BYTE $0xb9; LONG $0xc0000080 // mov ecx,IA32_EFER
	LOAD_EAX(EFEROFF)
	BYTE $0x66; BYTE $0x31; BYTE $0xd2 // xor edx,edx
	WRMSR
	BYTE $0x66; BYTE $0x0f; BYTE $0x01; BYTE $0x16; WORD $GDTROFF // lgdtl [disp16]
	LOAD_EAX(CR0OFF)
	BYTE $0x0f; BYTE $0x22; BYTE $0xc0 // mov cr0,eax (PE|PG)
	BYTE $0x66; BYTE $0xff; BYTE $0x2e; WORD $FAROFF // ljmp m16:32

TEXT apEntry<>(SB),NOSPLIT|NOFRAME,$0
	CLD
	MOVW $16,AX
	MOVW AX,DS
	MOVW AX,ES
	MOVW AX,SS
	MOVQ ·bootSlot(SB),BX
	LEAQ mailbox_bootstrapStack+512(BX),SP
	MOVQ ·sipiPage(SB),SI
	LIDT IDTROFF(SI)
	MOVQ CR4,AX
	BTL $18,AX
	JCC waitTask
	XORL CX,CX
	MOVL XCR0OFF(SI),AX
	MOVL XCR0OFF+4(SI),DX
	XSETBV
waitTask:
	MOVQ BX,SI
	MOVL $1,AX
	XCHGL AX,mailbox_ready(SI)
parked:
	PAUSE
	CMPL mailbox_start(SI),$0
	JE parked
	MOVQ mailbox_gp(SI),R14
	// runtime.allocm in the pinned toolchain allocates the g0 stack.
	// runtime.g starts with stack{lo, hi}. Use that stack so the guards
	// and the SP agree on entry to runtime.mstart.
	MOVQ 8(R14),SP
	ANDQ $-16,SP
	MOVQ R14,mailbox_tls(SI)
	LEAQ mailbox_tls+8(SI),AX // runtime TLS g is at FS:-8
	MOVQ AX,DX
	SHRQ $32,DX
	MOVL $0xc0000100,CX
	WRMSR
	XORQ BP,BP
	// Per-CPU set-up of the kernel, as a Go function value: context in
	// DX, g in R14, X15 zero. No register survives the call.
	MOVQ ·APSetup(SB),DX
	TESTQ DX,DX
	JZ nosetup
	SUBQ $16,SP
	MOVQ SI,(SP)
	XORPS X15,X15
	MOVQ (DX),AX
	CALL AX
	MOVQ (SP),SI
	ADDQ $16,SP
	XORQ BP,BP
nosetup:
	CALL mailbox_pc(SI)
halt:
	CLI
	HLT
	JMP halt

TEXT apFault<>(SB),NOSPLIT|NOFRAME,$0
	CLI
	MOVW $0x3f8,DX
	MOVB $'!',AX
	OUTB
faultHalt:
	HLT
	JMP faultHalt

TEXT ·ProcessorID(SB),NOSPLIT|NOFRAME,$0-8
	MOVL $1,AX
	CPUID
	SHRL $24,BX
	MOVQ BX,ret+0(FP)
	RET

TEXT ·apicBase(SB),NOSPLIT|NOFRAME,$0-8
	MOVL $0x1b,CX
	RDMSR
	MOVL AX,CX
	ANDL $0xc00,CX
	CMPL CX,$0x800
	JNE noapic
	SHLQ $32,DX
	ORQ DX,AX
	ANDQ $-4096,AX
	MOVQ AX,ret+0(FP)
	RET
noapic:
	MOVQ $0,ret+0(FP)
	RET

TEXT ·loadMMIO(SB),NOSPLIT|NOFRAME,$0-12
	MOVQ addr+0(FP),AX
	MOVL (AX),DX
	MOVL DX,ret+8(FP)
	RET

TEXT ·storeMMIO(SB),NOSPLIT|NOFRAME,$0-12
	MOVQ addr+0(FP),AX
	MOVL value+8(FP),DX
	MOVL DX,(AX)
	RET
