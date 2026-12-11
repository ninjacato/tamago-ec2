// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"log"
	"sync/atomic"

	"github.com/usbarmory/tamago/soc/amazon/ena"

	"github.com/ninjacato/tamago-ec2/ring3"
)

// isrTrampoline is the native ISR implementation (asm).
// It ACKs the LAPIC via the EOI register and returns via IRETQ.
// All MSI-X interrupts we care about share this handler — we do not
// demultiplex by vector because in polling mode the CQ is drained by
// the poll loop; the ISR's only job is "tell the APIC we got it."
func isrTrampoline()

// registerInterruptHandlers names the handler for every device interrupt
// vector. The ring3 package owns the interrupt table; its stubs continue in
// these handlers. Vector 255 is the LAPIC spurious vector, which must not be
// acknowledged; idleTimerVector and idleWakeVector only end a halt or a stay
// at ring 3.
func registerInterruptHandlers() {
	for v := 32; v < 256; v++ {
		addr := isrTrampolineAddr()
		switch v {
		case 255:
			addr = spuriousAddr()
		case idleTimerVector, idleWakeVector:
			addr = idleTimerTrampolineAddr()
		case int(ena.MSIXVectorBase) + 1, int(ena.MSIXVectorBase) + 2: // ENA TX and RX
			addr = ioTrampolineAddr()
		}
		ring3.SetHandler(v, addr)
	}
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

// isrTrampolineAddr returns the raw address of the asm isrTrampoline
// entry point (for IDT gate installation).
func isrTrampolineAddr() uintptr
func spuriousAddr() uintptr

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
	return atomic.LoadUint64(&isrHits)
}
