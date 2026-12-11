// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import (
	"fmt"
	"unsafe"
)

// Indices into the address list of switch_amd64.s.
const (
	entryFirst = iota // start of the code that must stay mapped at ring 3
	entryLast         // end of it
	entryEnterUser
	entrySyscall
	entryKernelReturn
	entryExcCommon
	entryIntStubs
	entryIntCommon
	entryIntUser
	entryIntDone
	entryIntAck
	entryIntIgnore
	entryCount
)

// defined in switch_amd64.s
//
//go:noescape
func entryAddrs(a *[entryCount]uintptr)

//go:nosplit
func entryAddr(i int) uintptr {
	var a [entryCount]uintptr
	entryAddrs(&a)
	return a[i]
}

// excTable holds the entry points for vectors 0 to 31.
var excTable [32]uintptr

// intHandlers holds, per vector, the code that handles a device interrupt.
// The stubs of switch_amd64.s continue there with the frame the CPU pushed
// for an interrupt at ring 0 on the stack and every register unchanged, so
// a handler ends in IRETQ.
var intHandlers [256]uintptr

// idtMem holds the interrupt table, which all CPUs share, on a page of its
// own: the page tables of ring 3 map it too.
var idtMem [2 * pageSize]byte

//go:nosplit
func idtBase() uintptr {
	return (uintptr(unsafe.Pointer(&idtMem[0])) + pageSize - 1) &^ (pageSize - 1)
}

// SetHandler registers the handler for a device interrupt vector (32 to
// 255). handler is the address of assembly code that expects the stack as
// the CPU leaves it for an interrupt at ring 0, preserves every register
// and returns with IRETQ. An interrupt that arrives while a thread runs at
// ring 3 ends that stay (see Enter) and then runs the same handler.
//
// Vectors without a handler are acknowledged and otherwise ignored; vector
// 255, the spurious vector of the interrupt controller, is not acknowledged.
func SetHandler(vector int, handler uintptr) {
	if vector < 32 || vector > 255 {
		panic("ring3: not a device interrupt vector")
	}
	intHandlers[vector] = handler
}

// buildIDT fills the interrupt table: gates for the CPU exceptions and for
// every device vector, all entered at ring 0 with interrupts off. Three
// exceptions get stacks of their own from the task state segment.
//
//go:nosplit
func buildIDT() {
	var a [entryCount]uintptr
	entryAddrs(&a)
	idt := (*[256][2]uint64)(unsafe.Pointer(idtBase()))
	for v := range idt {
		var target uintptr
		var ist uint64
		if v < 32 {
			target = excTable[v]
			switch v {
			case 2:
				ist = istNMI
			case 8:
				ist = istDoubleFault
			case 18:
				ist = istMachineChk
			}
		} else {
			target = a[entryIntStubs] + uintptr(v-32)*16
			if intHandlers[v] == 0 {
				intHandlers[v] = a[entryIntAck]
				if v == 255 {
					intHandlers[v] = a[entryIntIgnore]
				}
			}
		}
		// Offset bits 0-15, selector, stack table slot, type 0x8e
		// (present, ring 0, interrupt gate), offset bits 16-31; then
		// offset bits 32-63.
		t := uint64(target)
		idt[v][0] = t&0xffff | KernelCode<<16 | ist<<32 | 0x8e<<40 | (t>>16&0xffff)<<48
		idt[v][1] = t >> 32
	}
}

// checkEntryLayout verifies what the page tables of ring 3 and the interrupt
// table take for granted about the code in switch_amd64.s: that it lies
// between its two markers and that the interrupt stubs are 16 bytes apart.
func checkEntryLayout() error {
	var a [entryCount]uintptr
	entryAddrs(&a)
	lo, hi := a[entryFirst], a[entryLast]
	if hi <= lo || hi-lo > 64<<10 {
		return fmt.Errorf("ring3: entry code runs from %#x to %#x", lo, hi)
	}
	for i := entryEnterUser; i < entryIntAck; i++ {
		if p := a[i]; p < lo || p >= hi {
			return fmt.Errorf("ring3: entry point %d at %#x is outside the entry code (%#x to %#x)", i, p, lo, hi)
		}
	}
	for v, p := range excTable {
		if p < lo || p >= hi {
			return fmt.Errorf("ring3: the entry for exception %d at %#x is outside the entry code (%#x to %#x)", v, p, lo, hi)
		}
	}
	for v := 32; v < 256; v++ {
		stub := (*[5]byte)(unsafe.Pointer(a[entryIntStubs] + uintptr(v-32)*16))
		if stub[0] != 0x68 || stub[1] != byte(v) || stub[2] != 0 || stub[3] != 0 || stub[4] != 0 {
			return fmt.Errorf("ring3: the entry for interrupt %d does not start with its vector: % x", v, stub[:])
		}
	}
	return nil
}
