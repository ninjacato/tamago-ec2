//go:build tamago && amd64

package smp

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
)

// ACPI 6.5 sections 5.2.5 and 5.2.12. Only firmware-owned ACPI memory
// is dereferenced. The pinned boot environment maps it at its physical address.
func acpiProcessors() ([]uint32, error) {
	st := x64.UEFI.SystemTable
	entry, err := st.LocateConfiguration(uefi.MustParseGUID("8868e871-e4f1-11d3-bc22-0080c73c8881"))
	if err != nil {
		entry, err = st.LocateConfiguration(uefi.MustParseGUID("eb9d2d30-2d88-11d3-9a16-0090273fc14d"))
	}
	if err != nil {
		return nil, err
	}
	m, err := x64.UEFI.Boot.GetMemoryMap()
	if err != nil {
		return nil, err
	}
	read := func(addr uint64, n uint32) ([]byte, error) {
		for _, d := range m.Descriptors {
			switch d.Type {
			case uefi.EfiACPIReclaimMemory, uefi.EfiACPIMemoryNVS, uefi.EfiBootServicesData, uefi.EfiRuntimeServicesData:
			default:
				continue
			}
			if addr != 0 && addr >= d.PhysicalStart && addr < d.PhysicalEnd() && uint64(n) <= d.PhysicalEnd()-addr {
				return unsafe.Slice((*byte)(unsafe.Pointer(uintptr(addr))), n), nil
			}
		}
		return nil, fmt.Errorf("ACPI range %#x+%d outside firmware tables", addr, n)
	}
	root, err := read(entry.VendorTable, 20)
	if err != nil {
		return nil, err
	}
	if string(root[:8]) != "RSD PTR " || !checksumOK(root) {
		return nil, fmt.Errorf("invalid RSDP")
	}
	order := binary.LittleEndian
	rootAddr := uint64(order.Uint32(root[16:20]))
	width, signature := 4, "RSDT"
	if root[15] >= 2 {
		root, err = read(entry.VendorTable, 36)
		if err != nil {
			return nil, err
		}
		length := order.Uint32(root[20:])
		if length < 36 {
			return nil, fmt.Errorf("short extended RSDP")
		}
		root, err = read(entry.VendorTable, length)
		if err != nil {
			return nil, err
		}
		if !checksumOK(root) {
			return nil, fmt.Errorf("invalid extended RSDP checksum")
		}
		if x := order.Uint64(root[24:]); x != 0 {
			rootAddr, width, signature = x, 8, "XSDT"
		}
	}
	table := func(addr uint64) ([]byte, error) {
		h, err := read(addr, 36)
		if err != nil {
			return nil, err
		}
		length := order.Uint32(h[4:])
		if length < 36 {
			return nil, fmt.Errorf("short %.4s", h)
		}
		data, err := read(addr, length)
		if err != nil {
			return nil, err
		}
		if !checksumOK(data) {
			return nil, fmt.Errorf("bad %.4s checksum", h)
		}
		return data, nil
	}
	index, err := table(rootAddr)
	if err != nil {
		return nil, err
	}
	if string(index[:4]) != signature || (len(index)-36)%width != 0 {
		return nil, fmt.Errorf("invalid %s", signature)
	}
	for off := 36; off < len(index); off += width {
		addr := uint64(order.Uint32(index[off:]))
		if width == 8 {
			addr = order.Uint64(index[off:])
		}
		h, err := read(addr, 4)
		if err != nil {
			return nil, err
		}
		if string(h) != "APIC" {
			continue
		}
		madt, err := table(addr)
		if err != nil {
			return nil, err
		}
		if len(madt) < 44 {
			return nil, fmt.Errorf("short MADT")
		}
		return enabledAPs(madt[44:], uint32(ProcessorID()))
	}
	return nil, fmt.Errorf("MADT missing")
}

func checksumOK(data []byte) bool {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return sum == 0
}

func enabledAPs(records []byte, bsp uint32) ([]uint32, error) {
	var ids []uint32
	seen := make(map[uint32]bool)
	for len(records) > 0 {
		if len(records) < 2 || records[1] < 2 || int(records[1]) > len(records) {
			return nil, fmt.Errorf("invalid MADT record length")
		}
		r := records[:records[1]]
		records = records[len(r):]
		var id, flags uint32
		switch r[0] {
		case 0:
			if len(r) < 8 {
				return nil, fmt.Errorf("short local APIC record")
			}
			id, flags = uint32(r[3]), binary.LittleEndian.Uint32(r[4:])
		case 9:
			if len(r) < 16 {
				return nil, fmt.Errorf("short local x2APIC record")
			}
			id, flags = binary.LittleEndian.Uint32(r[4:]), binary.LittleEndian.Uint32(r[8:])
		default:
			continue
		}
		if flags&1 == 0 {
			continue
		}
		if id >= 255 || seen[id] {
			return nil, fmt.Errorf("unsupported or duplicate APIC ID %d", id)
		}
		seen[id] = true
		if id != bsp {
			ids = append(ids, id)
		}
	}
	if !seen[bsp] {
		return nil, fmt.Errorf("MADT missing boot CPU %d", bsp)
	}
	return ids, nil
}
