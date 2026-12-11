// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"errors"
	"fmt"
	"log"
	"runtime"

	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"

	"github.com/ninjacato/tamago-ec2/proc"
	"github.com/ninjacato/tamago-ec2/ring3"
)

// ServiceMemory is the amount of physical memory, in bytes, to set aside
// for a service at ring 3 (see StartService). It must be set before Run,
// because the memory is taken from the firmware, and is rounded up to a
// multiple of 2 MiB. Zero sets nothing aside.
var ServiceMemory uint64

var serviceMemory proc.Memory

// reserveService takes ServiceMemory bytes from the firmware's free memory.
// The firmware's allocation call cannot say where it put a block, so the
// place is chosen here from the firmware's memory map: above 4 GiB if
// possible, to leave the memory below for what needs it.
func reserveService() {
	const align = 2 << 20
	size := (ServiceMemory + align - 1) &^ (align - 1)
	if size == 0 {
		return
	}
	m, err := x64.UEFI.Boot.GetMemoryMap()
	if err != nil {
		fatal("service memory: reading the firmware's memory map: %v", err)
	}
	ramStart, ramEnd := runtime.MemRegion()
	// Above 4 GiB the lowest block that fits; failing that, the highest
	// below.
	var high, low uint64
	for _, d := range m.Descriptors {
		if d.Type != uefi.EfiConventionalMemory {
			continue
		}
		start := (max(d.PhysicalStart, align) + align - 1) &^ (align - 1)
		if start+size < start || start+size > d.PhysicalEnd() {
			continue
		}
		if start < ramEnd && ramStart < start+size {
			continue // the kernel's own memory
		}
		if start >= 4<<30 {
			if high == 0 || start < high {
				high = start
			}
		} else if start > low {
			low = start
		}
	}
	addr := high
	if addr == 0 {
		addr = low
	}
	if addr == 0 {
		fatal("service memory: no free block of %d MiB", size>>20)
	}
	if err := x64.UEFI.Boot.AllocatePages(uefi.AllocateAddress, uefi.EfiLoaderData, int(size), addr); err != nil {
		fatal("service memory: allocating %d MiB at %#x: %v", size>>20, addr, err)
	}
	serviceMemory = proc.Memory{Addr: uintptr(addr), Size: size}
	log.Printf("service memory: %d MiB at %#x", size>>20, addr)
}

// StartService loads the ELF image of a program built with package user
// into the memory set aside with ServiceMemory and runs it at ring 3.
// output receives what the service prints. Only one service can run at a
// time: the memory is cleared and reused.
func StartService(image []byte, output func(text []byte)) (*proc.Process, error) {
	if serviceMemory.Size == 0 {
		return nil, errors.New("no memory was set aside for a service: set ServiceMemory before Run")
	}
	// Without the time slice and the kick a thread that never makes a
	// system call would keep its CPU, and the kernel could not stop its
	// own world.
	if ring3.SliceTSC() == 0 {
		return nil, errors.New("this CPU's timer could not be measured, so stays at ring 3 cannot be bounded")
	}
	if !ring3.KernelMaps(uint64(serviceMemory.Addr), serviceMemory.Size) {
		return nil, fmt.Errorf("the kernel's page tables do not map the service's memory at %#x", serviceMemory.Addr)
	}
	return proc.Start(image, serviceMemory, proc.Config{
		Threads: runtime.GOMAXPROCS(0),
		Clock: func() (float64, int64) {
			return x64.AMD64.TimerMultiplier, x64.AMD64.TimerOffset
		},
		Output: output,
		// A CPU that runs threads all the time never reaches the
		// idle hook, which otherwise passes device interrupts on to
		// the receive loop.
		AfterInterrupt: func() { deliverIOWake() },
	})
}
