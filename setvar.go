// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package main

// go-boot/uefi v1.6.2 exposes variable reads. This bridge calls the firmware's
// SetVariable service with the name, vendor GUID, and attributes supplied by the caller.

import (
	"unsafe"

	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
)

//go:linkname uefiCallService github.com/usbarmory/go-boot/uefi.callService
func uefiCallService(fn uint64, args []uint64) (status uint64)

// EFI RuntimeServices offset for SetVariable (per UEFI spec 2.x;
// matches the table layout go-boot's other offsets use:
// GetVariable=0x48, GetNextVariableName=0x50, SetVariable=0x58).
const rtSetVariable = 0x58

const (
	efiVarNonVolatile       = 0x01
	efiVarBootServiceAccess = 0x02
	efiVarRuntimeAccess     = 0x04
)

// runtimeBase pulls the private .base field off the RuntimeServices
// struct via unsafe. RuntimeServices is a single-u64-field struct so
// (*uint64)(unsafe.Pointer(rt)) IS that field.
//
//go:nosplit
func runtimeBase() uint64 {
	return *(*uint64)(unsafe.Pointer(x64.UEFI.Runtime))
}

func setEFIVariable(name string, guid uefi.GUID, attrs uint32, data []byte) error {
	nameUTF16 := toUTF16LE(name)

	var dataPtr uint64
	if len(data) > 0 {
		dataPtr = uint64(ptrByte(&data[0]))
	}
	status := uefiCallService(runtimeBase()+rtSetVariable,
		[]uint64{
			uint64(ptrByte(&nameUTF16[0])),
			uint64(ptrByte(&guid[0])),
			uint64(attrs),
			uint64(len(data)),
			dataPtr,
		},
	)
	if status != 0 {
		return &efiError{status: status}
	}
	return nil
}

type efiError struct{ status uint64 }

func (e *efiError) Error() string {
	return "EFI SetVariable failed: status=0x" + hexU64(e.status)
}

// toUTF16LE encodes s as little-endian UTF-16 with a trailing 16-bit
// null. Duplicates go-boot's private toUTF16 since we can't call it by
// linkname reliably (it appends to []byte which makes the Go ABI fiddly).
func toUTF16LE(s string) []byte {
	out := make([]byte, 0, (len(s)+1)*2)
	for _, r := range s {
		if r >= 0x10000 {
			r -= 0x10000
			hi := 0xd800 + (r >> 10)
			lo := 0xdc00 + (r & 0x3ff)
			out = append(out, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
		} else {
			out = append(out, byte(r), byte(r>>8))
		}
	}
	out = append(out, 0, 0)
	return out
}

//go:nosplit
func ptrByte(b *byte) uintptr {
	return uintptr(unsafe.Pointer(b))
}

func hexU64(v uint64) string {
	const digits = "0123456789abcdef"
	var buf [16]byte
	for i := 15; i >= 0; i-- {
		buf[i] = digits[v&0xf]
		v >>= 4
	}
	return string(buf[:])
}
