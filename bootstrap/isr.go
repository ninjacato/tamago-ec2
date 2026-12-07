// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"encoding/binary"
	"log"
	"unsafe"

	"github.com/usbarmory/tamago/dma"
)

// isrTrampoline is the native ISR implementation (asm).
// It ACKs the LAPIC via the EOI register and returns via IRETQ.
// All MSI-X interrupts we care about share this handler — we do not
// demultiplex by vector because in polling mode the CQ is drained by
// the poll loop; the ISR's only job is "tell the APIC we got it."
func isrTrampoline()

var (
	idtBaseAddr uint64
	idtLimit    uint16
	idtLoaded   bool
)

// idtPointer is what we pass to LIDT: a 10-byte struct of
// { u16 limit, u64 base }. We pack it manually.
var idtPointer [10]byte

// idt_lidt is defined in isr_amd64.s and loads IDT from idtPointer.
func idt_lidt(ptr uintptr)

// installMSIXIDT builds an IDT, LIDTs it, masks the legacy 8259 PIC,
// and enables interrupts. Safe to call multiple times — idempotent.
func installMSIXIDT() {
	if idtLoaded {
		return
	}
	cli()
	maskPIC()

	const entries = 256
	const entrySize = 16
	const totalBytes = entries * entrySize

	// Reserve 4 KiB in the main DMA region for the IDT.
	// dma.Reserve hands back page-aligned writable memory; idtAddr
	// below is the physical (identity-mapped) address we'll LIDT.
	addr, buf := dma.Reserve(totalBytes, 4096)
	if addr == 0 {
		log.Printf("isr: dma.Reserve for IDT failed")
		return
	}

	// Zero the whole table.
	// Vectors 0..31 will hit a zeroed gate, which is a present=0 entry
	// (triple-fault on exception) — but if we hit an exception we're
	// broken anyway.
	for i := range buf {
		buf[i] = 0
	}

	// Populate vectors 32..254 with a gate pointing at isrTrampoline.
	// Gate descriptor layout (Intel SDM Vol 3A §6.14.1):
	//   0-1 : offset[15:0]
	//   2-3 : segment selector
	//   4   : IST (0 = use RSP)
	//   5   : type+attr (0x8E = present, ring 0, interrupt gate)
	//   6-7 : offset[31:16]
	//   8-11: offset[63:32]
	//   12-15: reserved/zero
	isrAddrVal := uint64(isrTrampolineAddr())

	// We pick up the current code segment selector from the
	// currently-active UEFI GDT. UEFI leaves CS pointing at a valid
	// flat 64-bit ring-0 descriptor, so reading CS and reusing it
	// keeps us in the same code segment.
	cs := readCS()

	for v := 32; v < entries-1; v++ { // 32..254; 255 reserved
		entry := buf[v*entrySize : (v+1)*entrySize]
		binary.LittleEndian.PutUint16(entry[0:], uint16(isrAddrVal))
		binary.LittleEndian.PutUint16(entry[2:], cs)
		entry[4] = 0 // IST
		entry[5] = 0x8e
		binary.LittleEndian.PutUint16(entry[6:], uint16(isrAddrVal>>16))
		binary.LittleEndian.PutUint32(entry[8:], uint32(isrAddrVal>>32))
	}

	idtBaseAddr = uint64(addr)
	idtLimit = uint16(totalBytes - 1)

	binary.LittleEndian.PutUint16(idtPointer[0:], idtLimit)
	binary.LittleEndian.PutUint64(idtPointer[2:], idtBaseAddr)

	log.Printf("isr: IDT @0x%x, ISR @0x%x, CS=0x%x", idtBaseAddr, isrAddrVal, cs)

	idt_lidt(uintptr(unsafe.Pointer(&idtPointer[0])))
	idtLoaded = true
	sti()
	log.Printf("isr: IDT loaded, interrupts enabled")
}

// setLAPICSpuriousVector sets the LAPIC SVR spurious-interrupt vector
// to 0xff. Must be called after LAPIC.Enable() (the LAPIC MMIO region
// isn't guaranteed-responsive until then). The LAPIC delivers
// "spurious" vectors when an IRQ is withdrawn between detection and
// delivery; default vector 0 would hit a zeroed IDT gate. Vector 0xff
// has our trampoline.
func setLAPICSpuriousVector() {
	const lapicSVR uintptr = 0xfee000f0
	svr := read32(lapicSVR)
	svr = (svr &^ 0xff) | 0xff
	write32(lapicSVR, svr)
}

// readCS reads the CS selector. Implemented in isr_amd64.s.
func readCS() uint16

// isrTrampolineAddr returns the raw address of the asm isrTrampoline
// entry point (for IDT gate installation).
func isrTrampolineAddr() uintptr

// maskPIC masks every IRQ at both 8259 PICs.
// Must be called before enabling interrupts, otherwise UEFI-era legacy
// IRQ sources (timer, keyboard, RTC) deliver into our IDT at
// unpredictable vectors and crash.
func maskPIC()

// maskAllIOAPIC writes the MASK bit in every IOAPIC redirection-table
// entry on the standard IOAPIC at 0xfec00000. UEFI leaves some
// redirections active (timer, keyboard, ACPI SCI, etc.); if any fire
// on our LAPIC while we're in the middle of descriptor posting we
// could be reentered into a vector we don't handle. Safe to call
// regardless of whether an IOAPIC is present — we just touch MMIO
// and read back the version.
func maskAllIOAPIC() {
	const base uintptr = 0xfec00000
	const IOREGSEL = 0x00
	const IOWIN = 0x10
	write32(base+IOREGSEL, 0x01) // IOAPICVER
	ver := read32(base + IOWIN)
	entries := int((ver>>16)&0xff) + 1
	for i := 0; i < entries; i++ {
		write32(base+IOREGSEL, uint32(0x10+i*2))
		write32(base+IOWIN, 1<<16)
	}
	log.Printf("isr: IOAPIC masked %d entries (ver=0x%x)", entries, ver)
}

func cli()
func sti()

// isrHits is incremented by isrTrampoline every time it fires.
// Read with isrHitsCount().
var isrHits uint64

// isrHitsCount returns the number of interrupts serviced so far.
func isrHitsCount() uint64 {
	return isrHits
}
