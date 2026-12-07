// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "textflag.h"

TEXT ·invlpg(SB),NOSPLIT,$0-8
	MOVQ  addr+0(FP), AX
	INVLPG (AX)
	RET

TEXT ·clflush(SB),NOSPLIT,$0-8
	MOVQ   addr+0(FP), AX
	CLFLUSH (AX)
	RET
