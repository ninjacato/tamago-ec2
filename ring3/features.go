// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import (
	"fmt"
	"strings"
)

// CPUInfo lists what the CPU offers to this guest and which of it is
// switched on.
type CPUInfo struct {
	Vendor   string `json:"vendor"`
	Brand    string `json:"brand"`
	Family   int    `json:"family"`
	Model    int    `json:"model"`
	Stepping int    `json:"stepping"`
	PhysBits int    `json:"phys_bits"`
	VirtBits int    `json:"virt_bits"`

	// Offered: named by CPUID.
	Offered map[string]bool `json:"offered"`
	// Enabled: set in the control registers of the CPU that ran the probe.
	Enabled map[string]bool `json:"enabled"`

	CR0  string `json:"cr0"`
	CR4  string `json:"cr4"`
	EFER string `json:"efer"`
	// The same registers as the firmware left them on the boot CPU.
	FirmwareEFER string `json:"firmware_efer"`
	FirmwareCR4  string `json:"firmware_cr4"`
	FirmwareNX   bool   `json:"firmware_nx"`
	XCR0         string `json:"xcr0,omitempty"`
	// XSaveBytes is the size of the extended register state for the
	// components enabled in XCR0.
	XSaveBytes int `json:"xsave_bytes,omitempty"`
	// ArchCapabilities is the MSR of that name, when the CPU has it.
	ArchCapabilities string `json:"arch_capabilities,omitempty"`
}

func regString(v ...uint32) string {
	var b strings.Builder
	for _, r := range v {
		for i := 0; i < 4; i++ {
			b.WriteByte(byte(r >> (8 * i)))
		}
	}
	return strings.TrimSpace(strings.TrimRight(b.String(), "\x00"))
}

func bit(v uint32, n uint) bool { return v>>n&1 != 0 }

// ReadCPUInfo reads the feature flags of the calling CPU.
func ReadCPUInfo() CPUInfo {
	var info CPUInfo
	maxLeaf, b, c, d := cpuid(0, 0)
	info.Vendor = regString(b, d, c)
	maxExt, _, _, _ := cpuid(0x80000000, 0)

	a1, _, c1, d1 := cpuid(1, 0)
	info.Stepping = int(a1 & 15)
	info.Model = int(a1 >> 4 & 15)
	info.Family = int(a1 >> 8 & 15)
	if info.Family == 15 {
		info.Family += int(a1 >> 20 & 0xff)
	}
	if info.Family >= 6 {
		info.Model |= int(a1>>16&15) << 4
	}

	var b7, c7, d7 uint32
	if maxLeaf >= 7 {
		_, b7, c7, d7 = cpuid(7, 0)
	}
	var d81, a88, b88, a821 uint32
	if maxExt >= 0x80000001 {
		_, _, _, d81 = cpuid(0x80000001, 0)
	}
	if maxExt >= 0x80000004 {
		var parts []uint32
		for leaf := uint32(0x80000002); leaf <= 0x80000004; leaf++ {
			a, b, c, d := cpuid(leaf, 0)
			parts = append(parts, a, b, c, d)
		}
		info.Brand = regString(parts...)
	}
	if maxExt >= 0x80000008 {
		a88, b88, _, _ = cpuid(0x80000008, 0)
		info.PhysBits = int(a88 & 0xff)
		info.VirtBits = int(a88 >> 8 & 0xff)
	}
	if maxExt >= 0x80000021 {
		a821, _, _, _ = cpuid(0x80000021, 0)
	}

	info.Offered = map[string]bool{
		// Entering and leaving ring 3.
		"syscall":  bit(d81, 11),
		"rdtscp":   bit(d81, 27),
		"fsgsbase": bit(b7, 0),
		"xsave":    bit(c1, 26),
		// Address spaces.
		"pcid":       bit(c1, 17),
		"invpcid":    bit(b7, 10),
		"nx":         bit(d81, 20),
		"pages_1g":   bit(d81, 26),
		"pge":        bit(d1, 13),
		"la57":       bit(c7, 16),
		"pku":        bit(c7, 3),
		"smep":       bit(b7, 7),
		"smap":       bit(b7, 20),
		"umip":       bit(c7, 2),
		"hypervisor": bit(c1, 31),
		// Speculation controls, Intel enumeration.
		"spec_ctrl_ibrs_ibpb": bit(d7, 26),
		"stibp":               bit(d7, 27),
		"ssbd":                bit(d7, 31),
		"md_clear":            bit(d7, 10),
		"l1d_flush":           bit(d7, 28),
		"arch_capabilities":   bit(d7, 29),
		// Speculation controls, AMD enumeration.
		"amd_ibpb":                bit(b88, 12),
		"amd_ibrs":                bit(b88, 14),
		"amd_stibp":               bit(b88, 15),
		"amd_ibrs_always_on":      bit(b88, 16),
		"amd_stibp_always_on":     bit(b88, 17),
		"amd_ibrs_preferred":      bit(b88, 18),
		"amd_ibrs_same_mode":      bit(b88, 19),
		"amd_ssbd":                bit(b88, 24),
		"amd_psfd":                bit(b88, 28),
		"amd_btc_no":              bit(b88, 29),
		"amd_ibpb_ret":            bit(b88, 30),
		"amd_sbpb":                bit(a821, 27),
		"amd_ibpb_brtype":         bit(a821, 28),
		"amd_srso_no":             bit(a821, 29),
		"amd_srso_user_kernel_no": bit(a821, 30),
	}

	cr0, cr4, efer := readCR0(), readCR4(), rdmsr(msrEFER)
	info.CR0 = fmt.Sprintf("%#x", cr0)
	info.CR4 = fmt.Sprintf("%#x", cr4)
	info.EFER = fmt.Sprintf("%#x", efer)
	info.Enabled = map[string]bool{
		"write_protect": cr0>>16&1 != 0,
		"pge":           cr4>>7&1 != 0,
		"umip":          cr4>>11&1 != 0,
		"la57":          cr4>>12&1 != 0,
		"fsgsbase":      cr4>>16&1 != 0,
		"pcid":          cr4>>17&1 != 0,
		"osxsave":       cr4>>18&1 != 0,
		"smep":          cr4>>20&1 != 0,
		"smap":          cr4>>21&1 != 0,
		"pku":           cr4>>22&1 != 0,
		"syscall":       efer&eferSCE != 0,
		"nx":            efer&eferNXE != 0,
	}
	info.FirmwareEFER = fmt.Sprintf("%#x", firmwareEFER)
	info.FirmwareCR4 = fmt.Sprintf("%#x", firmwareCR4)
	info.FirmwareNX = firmwareEFER&eferNXE != 0
	if cr4>>18&1 != 0 && maxLeaf >= 0xd {
		info.XCR0 = fmt.Sprintf("%#x", xgetbv0())
		_, size, _, _ := cpuid(0xd, 0)
		info.XSaveBytes = int(size)
	}
	if bit(d7, 29) {
		info.ArchCapabilities = fmt.Sprintf("%#x", rdmsr(0x10a))
	}
	return info
}

// hasIBPB reports whether the predictor barrier can be written.
func (info *CPUInfo) hasIBPB() bool {
	return info.Offered["spec_ctrl_ibrs_ibpb"] || info.Offered["amd_ibpb"]
}
