// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"log"
	"runtime"

	"github.com/usbarmory/tamago/soc/intel/pci"

	"github.com/ninjacato/tamago-ec2/ring3"
	"github.com/ninjacato/tamago-ec2/smp"
)

// pageTables selects the page tables the kernel runs on. "firmware" keeps
// the ones the firmware leaves behind, which map all memory readable,
// writable and executable, and only unmaps the first page. Anything else
// builds tables that map only what the kernel uses. The image build can set
// it, to compare the two.
var pageTables = "own"

var (
	// dmaRegion is the memory shared with the network device, if it
	// lies outside the runtime's memory.
	dmaRegion ring3.Region
	// deviceRegions are the registers of the devices found on the PCI
	// bus that the kernel drives.
	deviceRegions []ring3.Region
)

// protectMemory makes the kernel's memory as restricted as the selected
// page tables allow. It runs on the boot CPU after the exception handlers
// are installed and before the other CPUs start.
func protectMemory() {
	if pageTables != "firmware" {
		start, end := runtime.MemRegion()
		m := ring3.KernelMemory{
			RAM: ring3.Region{Addr: start, Size: end - start},
			Devices: append([]ring3.Region{
				{Addr: 0xfee00000, Size: 4096}, // this CPU's interrupt controller
				{Addr: 0xfec00000, Size: 4096}, // the I/O interrupt controller
			}, deviceRegions...),
		}
		if dmaRegion.Size != 0 {
			m.Data = append(m.Data, dmaRegion)
		}
		if serviceMemory.Size != 0 {
			m.Data = append(m.Data, ring3.Region{Addr: uint64(serviceMemory.Addr), Size: serviceMemory.Size})
		}
		if page := smp.BootPage(); page != 0 {
			m.Boot = ring3.Region{Addr: page, Size: 4096}
		}
		l, err := ring3.UseOwnTables(m)
		if err == nil {
			log.Printf("memory: own page tables (%d pages): code %#x+%#x, constants %#x+%#x, data %#x+%#x, %d more ranges, %d device ranges",
				l.Tables, l.Text.Addr, l.Text.Size, l.ReadOnly.Addr, l.ReadOnly.Size, l.Data.Addr, l.Data.Size,
				len(m.Data), len(m.Devices))
			return
		}
		log.Printf("memory: keeping the firmware's page tables: %v", err)
	}
	if err := ring3.UnmapZeroPage(); err != nil {
		log.Printf("memory: the zero page stays mapped: %v", err)
	}
}

// barRegion returns the memory range that base address register n of a PCI
// device describes. The size is found the standard way: the register reads
// back with the address bits it does not implement as zero when all ones
// are written to it. The device does not decode memory accesses meanwhile.
func barRegion(d *pci.Device, n int) ring3.Region {
	base := uint64(d.BaseAddress(n)) &^ 0xf // without the flag bits
	if base == 0 {
		return ring3.Region{}
	}
	off := uint32(pci.Bar0 + n*4)
	command := d.Read(0, pci.Command)
	d.Write(0, pci.Command, command&0xffff&^0b11)
	low := d.Read(0, off)
	d.Write(0, off, 0xffffffff)
	mask := uint64(d.Read(0, off)&^0xf) | 0xffffffff<<32
	d.Write(0, off, low)
	if low>>1&0b11 == 0b10 { // a 64-bit register
		high := d.Read(0, off+4)
		d.Write(0, off+4, 0xffffffff)
		mask = mask&0xffffffff | uint64(d.Read(0, off+4))<<32
		d.Write(0, off+4, high)
	}
	d.Write(0, pci.Command, command&0xffff)
	size := ^mask + 1
	// A size that makes no sense must not map half the address space.
	if size == 0 || size > 16<<20 {
		log.Printf("memory: PCI register %d at %#x reports size %#x; mapping 64 KiB", n, base, size)
		size = 64 << 10
	}
	return ring3.Region{Addr: base, Size: size}
}
