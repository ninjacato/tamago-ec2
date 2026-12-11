// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import "sync/atomic"

// excFrame is what the exception stubs leave on the stack.
type excFrame struct {
	Vector uint64
	Error  uint64
	RIP    uint64
	CS     uint64
	RFLAGS uint64
	RSP    uint64
	SS     uint64
}

// defined in entry_amd64.s
func outb(port uint16, v uint8)
func inb(port uint16) uint8
func readCR2() uint64
func haltForever()

// TriggerFault executes an undefined instruction at ring 0. It exists to
// test the path below and does not return.
func TriggerFault()

var faulting uint32

//go:nosplit
func faultByte(b byte) {
	// Wait for the transmit register of COM1, but not for ever.
	for i := 0; i < 1<<20; i++ {
		if inb(0x3fd)&0x20 != 0 {
			break
		}
	}
	outb(0x3f8, b)
}

//go:nosplit
func faultString(s string) {
	for i := 0; i < len(s); i++ {
		faultByte(s[i])
	}
}

//go:nosplit
func faultHex(name string, v uint64) {
	faultString(name)
	for shift := 60; shift >= 0; shift -= 4 {
		faultByte("0123456789abcdef"[v>>uint(shift)&15])
	}
}

// kernelFault handles a CPU exception raised by code at ring 0. Nothing can
// be assumed about the state of the Go runtime, so it writes one line to the
// serial port without taking locks and resets the machine through the
// keyboard controller. A second exception on the same CPU while doing so
// resets at once. Another CPU that faults meanwhile halts, so that the first
// report is complete and the lines do not mix.
//
//go:nosplit
func kernelFault(f *excFrame) {
	me := ^uint32(0)
	if c := currentCPU(); c != nil {
		me = c.index + 1
	}
	if !atomic.CompareAndSwapUint32(&faulting, 0, me) {
		if atomic.LoadUint32(&faulting) == me {
			outb(0x64, 0xfe)
		}
		haltForever()
	}
	faultString("\r\nRESULT: CPU_EXCEPTION")
	faultHex(" vector=0x", f.Vector)
	faultHex(" error=0x", f.Error)
	faultHex(" rip=0x", f.RIP)
	faultHex(" cr2=0x", readCR2())
	faultHex(" rsp=0x", f.RSP)
	faultHex(" cs=0x", f.CS)
	faultHex(" rflags=0x", f.RFLAGS)
	if c := currentCPU(); c != nil {
		faultHex(" cpu=0x", uint64(c.index))
	}
	faultString("\r\n")
	// Let the last bytes leave the UART before the reset.
	for i := 0; i < 1<<22; i++ {
		if inb(0x3fd)&0x40 != 0 {
			break
		}
	}
	outb(0x64, 0xfe)
	haltForever()
}
