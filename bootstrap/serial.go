// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import "unsafe"

// The pinned Go runtime routes stdout, stderr and panic output through write.
// Install this hook on the BSP before silencing EFI ConOut.
//
//go:linkname runtimeWrite runtime.overrideWrite
var runtimeWrite func(uintptr, unsafe.Pointer, int32) int32

func writeCOM1(fd uintptr, data unsafe.Pointer, count int32) int32

// Minimal 16550 UART driver at I/O port 0x3f8 (COM1).
// EC2's Nitro firmware emulates a standard 16550 there; UEFI's ConOut
// writes to the same port on our headless boot, which is how
// `aws ec2 get-console-output` picks up log.Printf output.

const (
	comBase = 0x3f8

	uartTHR     = 0      // tx holding register (write) — also RBR (read)
	uartLSR     = 5      // line status register
	uartLSRTHRE = 1 << 5 // transmit-holding-empty
)

// outb is implemented in serial_amd64.s.
func outb(port uint16, v uint8)

// inb is implemented in serial_amd64.s.
func inb(port uint16) uint8

// serialWriteByte busy-waits for the UART THR-empty and writes c.
// Safe to call from anywhere (no locking; single-CPU).
func serialWriteByte(c byte) {
	for inb(comBase+uartLSR)&uartLSRTHRE == 0 {
	}
	outb(comBase+uartTHR, c)
}

// serialWriteString writes s to the serial port, translating any bare
// '\n' into "\r\n" so terminals render it right.
func serialWriteString(s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			serialWriteByte('\r')
		}
		serialWriteByte(s[i])
	}
}
