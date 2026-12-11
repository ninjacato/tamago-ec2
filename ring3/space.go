// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import (
	"errors"
	"fmt"
	"sync/atomic"
	"unsafe"
)

// Perm says how a range of a Space may be used. Every mapping can be read.
type Perm uint8

const (
	PermWrite Perm = 1 << iota
	PermExec
	// PermUser makes the range reachable from ring 3. Without it only
	// the kernel's entry code, running on these page tables for a few
	// instructions, can touch it.
	PermUser
)

const largePage = 2 << 20

// Space is a set of page tables for threads at ring 3. It maps what the
// caller adds with Map and, as supervisor pages, the part of the kernel the
// CPU needs on the way in and out. No other kernel memory is in it.
//
// A Space must be complete before the first thread runs on it: changing a
// mapping later would need the other CPUs to drop cached translations,
// which is not implemented.
type Space struct {
	pageTables
	id   uint64
	pcid bool
	cpus uint32 // CPUs whose per-CPU areas are mapped
}

// pageTables is a tree of page tables under construction. Its memory comes
// from the kernel's heap, which the kernel reaches at the addresses the
// tables hold, and is never freed while the value lives.
type pageTables struct {
	root   uintptr
	chunks [][]byte
	spare  uintptr // next unused page of the last chunk
	left   int     // unused pages of the last chunk
	tables int
}

var spaceIDs uint64

// NewSpace returns a Space that holds only the kernel's entry area.
func NewSpace() (*Space, error) {
	if err := checkEntryLayout(); err != nil {
		return nil, err
	}
	if readCR4()&(1<<12) != 0 {
		return nil, errors.New("ring3: five-level paging is on; not supported")
	}
	if rdmsr(msrEFER)&eferNXE == 0 {
		return nil, errors.New("ring3: no-execute is not enabled")
	}
	// The switch saves and restores the SSE registers only. With the
	// extended state enabled a thread could use registers that would
	// then travel between threads unsaved.
	if readCR4()&cr4OSXSAVE != 0 {
		return nil, errors.New("ring3: extended register state is enabled; the switch does not save it")
	}
	_, _, c1, _ := cpuid(1, 0)
	s := &Space{
		id: atomic.AddUint64(&spaceIDs, 1),
		// Identifiers cannot be enabled while the kernel's own page
		// tables are tagged with one.
		pcid: c1>>17&1 != 0 && readCR3()&0xfff == 0,
	}
	s.root = s.newTable()
	if err := s.mapEntryArea(); err != nil {
		return nil, err
	}
	return s, nil
}

func (t *pageTables) newTable() uintptr {
	if t.left == 0 {
		const pages = 32
		chunk := make([]byte, (pages+1)*pageSize)
		t.chunks = append(t.chunks, chunk)
		t.spare = (uintptr(unsafe.Pointer(&chunk[0])) + pageSize - 1) &^ (pageSize - 1)
		t.left = pages
	}
	table := t.spare
	t.spare += pageSize
	t.left--
	t.tables++
	return table
}

// mapRange enters size bytes at va, backed by phys, with the bits of leaf
// in the entry of each page. 2 MiB pages are used where the three allow it
// and large is set. Entries above a page grant everything the CPU lets
// them grant; only paths to pages of ring 3 carry the user bit.
func (t *pageTables) mapRange(va, phys, size, leaf uint64, large bool) error {
	if va%pageSize != 0 || phys%pageSize != 0 || size%pageSize != 0 || size == 0 {
		return fmt.Errorf("ring3: mapping %#x+%#x at %#x is not page-aligned", phys, size, va)
	}
	if va+size < va || va+size > userAddrEnd {
		return fmt.Errorf("ring3: mapping at %#x+%#x is outside the lower half", va, size)
	}
	for size > 0 {
		big := large && va%largePage == 0 && phys%largePage == 0 && size >= largePage
		levels := 3 // table levels to walk before the entry is written
		if big {
			levels = 2
		}
		table := t.root
		for level := 3; level > 3-levels; level-- {
			e := &tableAt(table)[va>>(12+9*uint(level))&511]
			if *e&pteP == 0 {
				*e = uint64(t.newTable()) | pteP | pteRW
			} else if *e&ptePS != 0 {
				return fmt.Errorf("ring3: %#x is already mapped", va)
			}
			*e |= leaf & pteU
			table = uintptr(*e & pteAddr)
		}
		step := uint64(pageSize)
		entry := leaf
		index := va >> 12 & 511
		if big {
			step, entry, index = largePage, leaf|ptePS, va>>21&511
		}
		e := &tableAt(table)[index]
		if *e&pteP != 0 {
			return fmt.Errorf("ring3: %#x is already mapped", va)
		}
		*e = phys | entry
		va, phys, size = va+step, phys+step, size-step
	}
	return nil
}

// mapEntryArea maps, at the addresses the kernel uses, the code of
// switch_amd64.s, the interrupt table and the per-CPU areas of the CPUs
// that can run threads.
func (s *Space) mapEntryArea() error {
	var a [entryCount]uintptr
	entryAddrs(&a)
	lo := uint64(a[entryFirst]) &^ (pageSize - 1)
	hi := (uint64(a[entryLast]) + pageSize) &^ (pageSize - 1)
	if err := s.Map(lo, lo, hi-lo, PermExec); err != nil {
		return err
	}
	idt := uint64(idtBase())
	if err := s.Map(idt, idt, pageSize, 0); err != nil {
		return err
	}
	n := atomic.LoadUint32(&spaceCPUs)
	if n == 0 {
		return errors.New("ring3: SetCPUs has not been called")
	}
	s.cpus = n
	cpus := uint64(cpuBase())
	return s.Map(cpus, cpus, uint64(n)*uint64(cpuAreaSize), PermWrite)
}

// Map makes the size bytes of physical memory at phys appear at address va.
// All three must be multiples of the page size. The kernel must be able to
// reach the page tables it builds, and they are only read by the CPU, so
// the memory behind va is never touched here.
func (s *Space) Map(va, phys, size uint64, perm Perm) error {
	leaf := uint64(pteP)
	if perm&PermWrite != 0 {
		leaf |= pteRW
	}
	if perm&PermExec == 0 {
		leaf |= pteNX
	}
	if perm&PermUser != 0 {
		leaf |= pteU
	}
	return s.mapRange(va, phys, size, leaf, true)
}

// Lookup translates va the way the CPU would on this Space.
func (s *Space) Lookup(va uint64) (phys uint64, perm Perm, ok bool) {
	m, ok := walk(s.root, va)
	if !ok {
		return 0, 0, false
	}
	if m.writable {
		perm |= PermWrite
	}
	if !m.noExec {
		perm |= PermExec
	}
	if m.user {
		perm |= PermUser
	}
	return m.phys, perm, true
}

// Tables returns the number of page-table pages the Space uses.
func (s *Space) Tables() int { return s.tables }

// KernelMaps reports whether the kernel's own page tables map the size
// bytes at addr at the same addresses, writable and for ring 0 only, so
// that the kernel can use the memory as it is.
func KernelMaps(addr, size uint64) bool {
	root := uintptr(readCR3() & pteAddr)
	for va := addr &^ (pageSize - 1); va < addr+size; va += pageSize {
		m, ok := walk(root, va)
		if !ok || m.phys != va || !m.writable || m.user {
			return false
		}
	}
	return true
}
