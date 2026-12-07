// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"log"
	"unsafe"

	"github.com/usbarmory/go-boot/uefi/x64"
)

const (
	ptePCD = 1 << 4
	ptePWT = 1 << 3
	pteNX  = 1 << 63
	pteRW  = 1 << 1
)

func invlpg(addr uintptr)
func clflush(addr uintptr)

func dumpPTE(label string, addr uintptr) {
	pteAddr, level, page := x64.AMD64.FindPTE(uint64(addr), 0)
	if pteAddr == 0 {
		log.Printf("pte[%s]: addr=0x%x NOT MAPPED (level=%d terminal=0x%x)", label, addr, level, page)
		return
	}
	entry := *(*uint64)(unsafe.Pointer(uintptr(pteAddr)))
	pcd := entry&ptePCD != 0
	pwt := entry&ptePWT != 0
	nx := entry&pteNX != 0
	rw := entry&pteRW != 0
	var kind string
	switch {
	case pcd && pwt:
		kind = "UC"
	case pcd && !pwt:
		kind = "UC-"
	case !pcd && pwt:
		kind = "WT"
	default:
		kind = "WB"
	}
	log.Printf("pte[%s]: addr=0x%x pte@0x%x entry=0x%x L%d PCD=%v PWT=%v NX=%v RW=%v cache=%s",
		label, addr, pteAddr, entry, level, pcd, pwt, nx, rw, kind)
}

// setPTEUncached marks the page containing addr as uncached (PAT slot
// with type UC). This is belt-and-suspenders alongside the MTRR setup;
// it ensures device MMIO BARs aren't write-combined or write-cached by
// the CPU even if a stray PAT slot maps to something other than UC.
func setPTEUncached(addr uintptr) (oldEntry, newEntry uint64) {
	pteAddr, _, _ := x64.AMD64.FindPTE(uint64(addr), 0)
	if pteAddr == 0 {
		return 0, 0
	}
	oldEntry = *(*uint64)(unsafe.Pointer(uintptr(pteAddr)))
	_, level, _ := x64.AMD64.FindPTE(uint64(addr), 0)
	patBit := uint64(1 << 12)
	if level == 1 {
		patBit = 1 << 7
	}
	// Select a UC entry from the actual IA32_PAT, which is also copied
	// to each AP. On the architectural default, PAT slot 4 is WB.
	pat := readMSR(0x277)
	for slot := uint(0); slot < 8; slot++ {
		if byte(pat>>(slot*8)) == 0 {
			newEntry = oldEntry &^ (ptePCD | ptePWT | patBit)
			if slot&1 != 0 {
				newEntry |= ptePWT
			}
			if slot&2 != 0 {
				newEntry |= ptePCD
			}
			if slot&4 != 0 {
				newEntry |= patBit
			}
			break
		}
	}
	if newEntry == 0 {
		return oldEntry, oldEntry
	}
	x64.AMD64.SetWriteProtect(false)
	*(*uint64)(unsafe.Pointer(uintptr(pteAddr))) = newEntry
	x64.AMD64.SetWriteProtect(true)
	invlpg(addr)
	return oldEntry, newEntry
}
