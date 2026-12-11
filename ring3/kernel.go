// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import (
	"errors"
	"fmt"
	"unsafe"
)

// Region is a range of physical memory.
type Region struct {
	Addr, Size uint64
}

func (r Region) pages() (lo, size uint64) {
	lo = r.Addr &^ (pageSize - 1)
	return lo, (r.Addr+r.Size+pageSize-1)&^(pageSize-1) - lo
}

// KernelMemory lists what the kernel uses of the machine's memory. Nothing
// else is in the page tables that UseOwnTables builds.
type KernelMemory struct {
	// RAM is the memory of the Go runtime. The kernel's image lies at
	// its start and is mapped as its parts require; the rest is data.
	RAM Region
	// Data are further ranges the kernel reads and writes: buffers
	// shared with devices, the memory of a service.
	Data []Region
	// Devices are device registers. They are mapped without caching.
	Devices []Region
	// Boot is the page the other CPUs start on. It can be written and
	// executed until SealBoot.
	Boot Region
}

// Layout says what the kernel's page tables map, for the log.
type Layout struct {
	Text, ReadOnly, Data Region
	Tables               int
}

var (
	kernelTables *pageTables
	kernelBoot   Region
)

// defined in cpu_amd64.s
func imageBounds(b *[5]uintptr)
func writeCR3(v uint64)
func writeCR0(v uint64)
func invlpg(addr uintptr)

const cr0WP = 1 << 16

// OwnTables reports whether the kernel runs on page tables of its own.
func OwnTables() bool { return kernelTables != nil }

// UseOwnTables replaces the firmware's page tables, which map all memory
// readable, writable and executable, by tables that map only what the
// kernel uses and only for that use:
//
//   - the kernel's code can be read and executed, not written;
//   - its constants can be read;
//   - its variables, heap and stacks and the ranges in m.Data can be read
//     and written, not executed;
//   - device registers likewise, and uncached;
//   - nothing else is mapped: not the first page, so a nil pointer raises a
//     page fault, and not the firmware.
//
// Call it on the boot CPU, after InstallCPU and before the other CPUs
// start; they must then be started on the new tables.
func UseOwnTables(m KernelMemory) (Layout, error) {
	var l Layout
	if kernelTables != nil {
		return l, errors.New("ring3: the kernel already has its own page tables")
	}
	if readCR4()&(1<<12) != 0 {
		return l, errors.New("ring3: five-level paging is on; not supported")
	}
	if rdmsr(msrEFER)&eferNXE == 0 {
		return l, errors.New("ring3: no-execute is not enabled; call InstallCPU first")
	}
	if readCR4()&cr4PCIDE != 0 {
		return l, errors.New("ring3: process-context identifiers are already on")
	}

	// The parts of the image, from symbols the linker defines. The
	// linker starts the code, the constants and the variables on a page
	// of their own each. It has no symbol for the start of the
	// variables: they begin with a few small tables that are only read
	// after start-up, followed by the data without pointers, so the
	// page that holds the start of that data is taken as the first.
	var b [5]uintptr
	imageBounds(&b)
	text, etext, rodata, roEnd, data := uint64(b[0]), uint64(b[1]), uint64(b[2]), uint64(b[3]), uint64(b[4])&^(pageSize-1)
	up := func(v uint64) uint64 { return (v + pageSize - 1) &^ (pageSize - 1) }
	ramEnd := m.RAM.Addr + m.RAM.Size
	if text%pageSize != 0 || rodata%pageSize != 0 || m.RAM.Addr%pageSize != 0 || ramEnd%pageSize != 0 ||
		text < m.RAM.Addr || etext <= text || rodata < up(etext) || roEnd <= rodata ||
		data < up(roEnd) || data-up(roEnd) > 4<<20 || data >= ramEnd {
		return l, fmt.Errorf("ring3: unexpected image layout: code %#x to %#x, constants %#x to %#x, variables from %#x, memory %#x to %#x",
			text, etext, rodata, roEnd, data, m.RAM.Addr, ramEnd)
	}
	l.Text = Region{text, up(etext) - text}
	l.ReadOnly = Region{rodata, data - rodata}
	l.Data = Region{data, ramEnd - data}

	t := &pageTables{}
	t.root = t.newTable()
	ident := func(r Region, leaf uint64, large bool) error {
		lo, size := r.pages()
		if size == 0 {
			return nil
		}
		return t.mapRange(lo, lo, size, leaf, large)
	}
	if err := ident(l.Text, pteP, true); err != nil {
		return l, err
	}
	if err := ident(l.ReadOnly, pteP|pteNX, true); err != nil {
		return l, err
	}
	if err := ident(l.Data, pteP|pteRW|pteNX, true); err != nil {
		return l, err
	}
	for _, r := range m.Data {
		if err := ident(r, pteP|pteRW|pteNX, true); err != nil {
			return l, err
		}
	}
	device := pteP | pteRW | pteNX | uncachedBits()
	for _, r := range m.Devices {
		if err := ident(r, device, false); err != nil {
			return l, err
		}
	}
	// The boot page holds code and the values the other CPUs start
	// with, which the caller still has to fill in.
	if m.Boot.Size != 0 {
		if err := ident(m.Boot, pteP|pteRW, false); err != nil {
			return l, err
		}
	}
	// The other CPUs load the root in 32-bit mode.
	if uint64(t.root) >= 4<<30 {
		return l, errors.New("ring3: the page tables lie above 4 GiB")
	}
	// Nothing below may fault: check what the next instructions touch.
	c := currentCPU()
	for _, p := range []uintptr{
		uintptr(unsafe.Pointer(&l)), // this stack
		entryAddr(entryFirst), idtBase(), uintptr(unsafe.Pointer(c)), t.root,
	} {
		if m, ok := walk(t.root, uint64(p)); !ok || m.phys != uint64(p) {
			return l, fmt.Errorf("ring3: the new page tables do not map %#x", p)
		}
	}
	l.Tables = t.tables

	kernelTables, kernelBoot = t, m.Boot
	writeCR0(readCR0() | cr0WP)
	writeCR3(uint64(t.root))
	flushTLB() // the firmware may have marked its pages as global
	if c != nil {
		c.kernelRoot = uint64(t.root)
	}
	return l, nil
}

// uncachedBits returns the entry bits of a 4 KiB page that select the
// "uncacheable" memory type in the CPU's page attribute table, whatever the
// firmware has put into that table.
func uncachedBits() uint64 {
	const pwt, pcd, pat = 1 << 3, 1 << 4, 1 << 7
	table := rdmsr(0x277)
	for slot := uint(0); slot < 8; slot++ {
		if byte(table>>(slot*8)) != 0 {
			continue
		}
		var bits uint64
		if slot&1 != 0 {
			bits |= pwt
		}
		if slot&2 != 0 {
			bits |= pcd
		}
		if slot&4 != 0 {
			bits |= pat
		}
		return bits
	}
	return pwt | pcd // the type of this pair in the table every CPU starts with
}

// MapDevice adds device registers to the kernel's page tables. It does
// nothing while the kernel runs on the firmware's tables, which map
// everything. A range that is already mapped is left as it is.
func MapDevice(r Region) error {
	t := kernelTables
	if t == nil {
		return nil
	}
	lo, size := r.pages()
	leaf := pteP | pteRW | pteNX | uncachedBits()
	for va := lo; va < lo+size; va += pageSize {
		if _, ok := walk(t.root, va); ok {
			continue
		}
		if err := t.mapRange(va, va, pageSize, leaf, false); err != nil {
			return err
		}
	}
	return nil
}

// SealBoot takes the rights to write and to execute the boot page away
// once the other CPUs have started. The page stays readable: a CPU that the runtime has
// not yet given a thread still has its first descriptor tables there.
func SealBoot() {
	t := kernelTables
	if t == nil || kernelBoot.Size == 0 {
		return
	}
	lo, size := kernelBoot.pages()
	for va := lo; va < lo+size; va += pageSize {
		table := t.root
		for level := 3; level > 0; level-- {
			table = uintptr(tableAt(table)[va>>(12+9*uint(level))&511] & pteAddr)
		}
		e := &tableAt(table)[va>>12&511]
		*e = *e&^pteRW | pteNX
		invlpg(uintptr(va))
	}
}
