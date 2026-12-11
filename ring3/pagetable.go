// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import (
	"errors"
	"fmt"
	"unsafe"
)

const (
	pteP  = 1 << 0
	pteRW = 1 << 1
	pteU  = 1 << 2
	ptePS = 1 << 7
	pteNX = 1 << 63

	pteAddr = 0x000f_ffff_ffff_f000

	pageSize = 4096

	// The ring 3 pages go into one slot of the top-level table that the
	// firmware leaves empty, far above the identity mapping.
	userSlot = 128
	// UserBase is the lowest address of that slot.
	UserBase    = userSlot << 39
	userCodeVA  = UserBase + 1*pageSize
	userStackVA = UserBase + 3*pageSize
)

// pageMem backs the page tables and the two pages of the ring 3 stub.
var pageMem [7*pageSize + pageSize - 1]byte

func pageAt(i int) uintptr {
	base := (uintptr(unsafe.Pointer(&pageMem[0])) + pageSize - 1) &^ (pageSize - 1)
	return base + uintptr(i)*pageSize
}

func tableAt(addr uintptr) *[512]uint64 { return (*[512]uint64)(unsafe.Pointer(addr)) }

// mapping is the result of walking the page tables for one address.
type mapping struct {
	phys     uint64
	user     bool // reachable from ring 3
	writable bool
	noExec   bool
}

// walk translates va through the tables at root, the way the CPU does with
// four levels. The tables must be readable at their physical addresses.
func walk(root uintptr, va uint64) (m mapping, ok bool) {
	m.user, m.writable = true, true
	table := root
	for level := 3; ; level-- {
		shift := uint(12 + 9*level)
		e := tableAt(table)[va>>shift&511]
		if e&pteP == 0 {
			return m, false
		}
		m.user = m.user && e&pteU != 0
		m.writable = m.writable && e&pteRW != 0
		m.noExec = m.noExec || e&pteNX != 0
		if level == 0 || (level < 3 && e&ptePS != 0) {
			size := uint64(1) << shift
			m.phys = e&pteAddr&^(size-1) | va&(size-1)
			return m, true
		}
		table = uintptr(e & pteAddr)
	}
}

// userSpace describes the memory of the ring 3 stub.
type userSpace struct {
	kernelRoot uintptr // the page tables the kernel runs on
	userRoot   uintptr // a copy with the same contents, to switch to
	code       uintptr // kernel address of the stub's code page
	stack      uintptr // kernel address of the stub's stack page
	noExec     bool    // the stack is mapped non-executable
}

var space *userSpace

// setupUserSpace maps one code page and one stack page for ring 3 at
// UserBase, in the page tables all CPUs run on, and builds a second
// top-level table with the same contents.
//
// The second table exists to measure what loading another table costs. It
// maps everything the first one does, so it does not hide kernel memory
// from ring 3; only the missing user bit on kernel pages does.
func setupUserSpace() (*userSpace, error) {
	if space != nil {
		return space, nil
	}
	if readCR4()&(1<<12) != 0 {
		return nil, errors.New("five-level paging is on; not supported")
	}
	u := &userSpace{
		kernelRoot: uintptr(readCR3() & pteAddr),
		userRoot:   pageAt(0),
		code:       pageAt(4),
		stack:      pageAt(5),
		noExec:     rdmsr(msrEFER)&eferNXE != 0,
	}
	pdpt, pd, pt := pageAt(1), pageAt(2), pageAt(3)
	for i := 0; i < 6; i++ {
		p := pageAt(i)
		if m, ok := walk(u.kernelRoot, uint64(p)); !ok || m.phys != uint64(p) {
			return nil, fmt.Errorf("page at %#x is not identity-mapped", p)
		}
	}

	var nx uint64
	if u.noExec {
		nx = pteNX
	}
	// Code: readable and executable. Stack: writable, not executable.
	tableAt(pt)[userCodeVA>>12&511] = uint64(u.code) | pteP | pteU
	tableAt(pt)[userStackVA>>12&511] = uint64(u.stack) | pteP | pteRW | pteU | nx
	tableAt(pd)[0] = uint64(pt) | pteP | pteRW | pteU
	tableAt(pdpt)[0] = uint64(pd) | pteP | pteRW | pteU

	slot := &tableAt(u.kernelRoot)[userSlot]
	entry := uint64(pdpt) | pteP | pteRW | pteU
	if *slot != 0 && *slot != entry {
		return nil, fmt.Errorf("top-level slot %d is in use: %#x", userSlot, *slot)
	}
	pokeProtected(uintptr(unsafe.Pointer(slot)), entry)
	*tableAt(u.userRoot) = *tableAt(u.kernelRoot)

	for _, root := range []uintptr{u.kernelRoot, u.userRoot} {
		if m, ok := walk(root, userCodeVA); !ok || !m.user || m.writable || m.phys != uint64(u.code) {
			return nil, fmt.Errorf("code page mapped wrongly: %+v", m)
		}
		if m, ok := walk(root, userStackVA); !ok || !m.user || !m.writable || m.phys != uint64(u.stack) {
			return nil, fmt.Errorf("stack page mapped wrongly: %+v", m)
		}
	}
	space = u
	return u, nil
}

// splitMem backs the two tables UnmapZeroPage may have to add.
var splitMem [2*pageSize + pageSize - 1]byte

// UnmapZeroPage removes the mapping of the first 4 KiB of memory from the
// page tables the CPU runs on, so that a nil pointer dereference raises a
// page fault. The firmware maps low memory with large pages; the ones that
// cover address 0 are split, with every other address translated as before.
//
// Call it on the boot CPU before the other CPUs start: they load the same
// tables and no other CPU has to drop a cached translation. The exception
// handlers must be installed first.
func UnmapZeroPage() error {
	if readCR4()&(1<<12) != 0 {
		return errors.New("five-level paging is on; not supported")
	}
	const patLarge, pat4K = 1 << 12, 1 << 7
	root := uintptr(readCR3() & pteAddr)
	spare := (uintptr(unsafe.Pointer(&splitMem[0])) + pageSize - 1) &^ (pageSize - 1)
	used := 0

	table := root
	for level := 3; level > 0; level-- {
		slot := &tableAt(table)[0]
		e := *slot
		if e&pteP == 0 {
			return nil // nothing is mapped there
		}
		if level == 3 || e&ptePS == 0 {
			table = uintptr(e & pteAddr)
			continue
		}
		// A large page. Replace it by a table of 512 pages of the
		// next size down with the same attributes.
		if used == 2 {
			return errors.New("unexpected page-table layout")
		}
		t := spare + uintptr(used)*pageSize
		used++
		if m, ok := walk(root, uint64(t)); !ok || m.phys != uint64(t) {
			return fmt.Errorf("page at %#x is not identity-mapped", t)
		}
		size := uint64(1) << (12 + 9*uint(level-1))
		base := e & pteAddr &^ (512*size - 1)
		attr := e &^ pteAddr
		if level == 2 {
			attr |= e & patLarge // still a large page: same layout
		} else {
			attr &^= ptePS // in a 4 KiB entry bit 7 selects the cache type
			if e&patLarge != 0 {
				attr |= pat4K
			}
		}
		for i := range tableAt(t) {
			tableAt(t)[i] = attr | (base + uint64(i)*size)
		}
		pokeProtected(uintptr(unsafe.Pointer(slot)), uint64(t)|pteP|pteRW|e&pteU)
		table = t
	}
	slot := &tableAt(table)[0]
	if *slot&pteP != 0 {
		pokeProtected(uintptr(unsafe.Pointer(slot)), 0)
	}
	flushTLB()

	if _, ok := walk(root, 0); ok {
		return errors.New("address 0 is still mapped")
	}
	for _, va := range []uint64{pageSize, 1 << 21, uint64(spare), uint64(root)} {
		if m, ok := walk(root, va); !ok || m.phys != va {
			return fmt.Errorf("address %#x is no longer identity-mapped", va)
		}
	}
	return nil
}
