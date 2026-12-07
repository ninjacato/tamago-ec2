// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

// CPU control register / flags helpers (asm in envdump_amd64.s).
// These are used by the HTTP status page to show low-level CPU
// state from the bare-metal Go binary.

func readCR0() uint64
func readCR3() uint64
func readCR4() uint64
func readRFLAGS() uint64
func readMSR(n uint32) uint64
func cpuidLeaf(leaf uint32) (eax, ebx, ecx, edx uint32)

// maskAllLAPICLVT clears enables on every LAPIC LVT entry by setting
// the MASK bit (bit 16). Call after LAPIC.Enable so the SW-enabled
// bit of SVR is set. Leaves the spurious vector untouched.
func maskAllLAPICLVT() {
	const lapicBase uintptr = 0xfee00000
	for _, off := range []uintptr{0x320, 0x330, 0x340, 0x350, 0x360, 0x370} {
		v := read32(lapicBase + off)
		write32(lapicBase+off, v|(1<<16))
	}
	// Disarm TSC-deadline too — writing 0 disables it.
	_, _, features, _ := cpuidLeaf(1)
	if features&(1<<24) != 0 {
		writeMSR(0x6e0, 0)
	}
}

// writeMSR is implemented in envdump_amd64.s.
func writeMSR(n uint32, v uint64)
