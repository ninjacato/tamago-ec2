//go:build tamago && amd64

// Package smp starts Go scheduler threads on additional x86-64 CPUs after
// taking ownership of the machine from UEFI.
package smp

import (
	"fmt"
	"runtime"
	"runtime/goos"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
)

var sipiPage uint64

var mpGUID = uefi.MustParseGUID("3fdda605-a76e-4f46-ad29-12f4531b3d08")

// The pinned go-boot wrapper takes the address of the function table entry.
//
//go:linkname firmwareCall github.com/usbarmory/go-boot/uefi.callService
func firmwareCall(entry uint64, args []uint64) uint64

// EFI owns these output parameters during synchronous calls. Static storage
// keeps the addresses stable even if the caller's Go stack grows.
var firmware struct {
	total, enabled uint64
	info           struct {
		id       uint64
		flags    uint32
		location [13]uint32 // room for EFI extended topology
	}
}

type mailbox struct {
	ready          uint32
	start          uint32
	gp             uintptr
	pc             uintptr
	tls            uintptr
	bootstrapStack [512]byte // valid stack before the runtime dispatches an M
}

// APSetup, if not nil when the secondary CPUs are started, runs on each of
// them once, when the runtime gives the CPU its thread and before any other
// Go code runs there. It is called on the thread's system stack with
// interrupts disabled and without a P: it must be nosplit and must not
// allocate, block or print. It may enable interrupts.
var APSetup func()

// BootPage returns the address of the page the secondary CPUs start on,
// once StartWithBSPSetup has allocated it, or zero if there are none. The
// page tables the CPUs start with must map it for reading, writing and
// execution at that address until StartWithBSPSetup returns.
func BootPage() uint64 { return sipiPage }

var (
	workers    []mailbox
	bootSlot   *mailbox // only republished after the previous AP acknowledges entry
	nextWorker atomic.Uint32
	started    atomic.Bool
)

func address[T any](p *T) uint64 { return uint64(uintptr(unsafe.Pointer(p))) }

func discover() ([]uint32, error) {
	mp, err := x64.UEFI.Boot.LocateProtocol(mpGUID)
	if err != nil {
		// The MP Services protocol is optional. A UEFI OS loader may
		// instead obtain the enabled processor IDs from ACPI.
		ids, acpiErr := acpiProcessors()
		if acpiErr != nil {
			return nil, fmt.Errorf("EFI MP Services: %v; ACPI: %w", err, acpiErr)
		}
		return ids, nil
	}
	if status := firmwareCall(mp, []uint64{mp, address(&firmware.total), address(&firmware.enabled)}); status != 0 {
		return nil, fmt.Errorf("GetNumberOfProcessors: %#x", status)
	}
	var ids []uint32
	for i := uint64(0); i < firmware.total; i++ {
		if status := firmwareCall(mp+8, []uint64{mp, i, address(&firmware.info)}); status != 0 {
			return nil, fmt.Errorf("GetProcessorInfo(%d): %#x", i, status)
		}
		// Only enabled application processors accept startup IPIs.
		flags := firmware.info.flags
		if flags&2 == 0 || flags&1 != 0 {
			continue
		}
		id := firmware.info.id
		if id >= 255 {
			return nil, fmt.Errorf("APIC ID %d requires x2APIC", id)
		}
		ids = append(ids, uint32(id))
	}
	if uint64(len(ids)+1) != firmware.enabled {
		return nil, fmt.Errorf("inconsistent EFI processor counts")
	}
	return ids, nil
}

func preparePage(page uintptr) bool
func refreshPage(page uintptr) bool
func apicBase() uintptr
func loadMMIO(addr uintptr) uint32
func storeMMIO(addr uintptr, value uint32)

// ProcessorID returns the initial xAPIC ID of the executing logical processor.
func ProcessorID() uint64

// StartWithBSPSetup exits EFI Boot Services and starts the secondary CPUs.
// Call it once on the boot CPU. After the handoff, setup receives the final
// memory map and can configure device IRQs before the secondary CPUs start.
// Use a hardware console after the handoff. On success it returns the number
// of online CPUs.
func StartWithBSPSetup(setup func(*uefi.MemoryMap) error) (int, error) {
	if !started.CompareAndSwap(false, true) {
		return 0, fmt.Errorf("SMP startup already attempted")
	}
	ids, err := discover()
	if err != nil {
		return 0, err
	}
	base := apicBase()
	if len(ids) > 0 {
		if base == 0 {
			return 0, fmt.Errorf("enabled xAPIC required")
		}
		workers = make([]mailbox, len(ids))
		// The SIPI vector addresses a 4 KiB page below 1 MiB. Ask firmware
		// for executable loader memory rather than assuming a free address.
		sipiPage = 0xfffff
		status := firmwareCall(x64.UEFI.SystemTable.BootServices+0x28,
			[]uint64{uefi.AllocateMaxAddress, uefi.EfiLoaderCode, 1, address(&sipiPage)})
		if status != 0 {
			return 0, fmt.Errorf("allocate SIPI page: %#x", status)
		}
		if sipiPage == 0 {
			// Callers unmap the first page to catch nil pointers.
			return 0, fmt.Errorf("firmware gave page 0 as the SIPI page")
		}
		if !preparePage(uintptr(sipiPage)) {
			_ = x64.UEFI.Boot.FreePages(sipiPage, uefi.PageSize)
			return 0, fmt.Errorf("SIPI requires a 32-bit CR3 and entry point, with PCID disabled")
		}
	}
	x64.Console.Out = 0
	x64.UEFI.Console.Out = 0
	memoryMap, err := exitBootServices()
	if err != nil {
		return 0, fmt.Errorf("ExitBootServices: %w", err)
	}
	if setup != nil {
		if err := setup(memoryMap); err != nil {
			return 0, err
		}
		// setup may have changed what every CPU must agree on.
		if len(ids) > 0 && !refreshPage(uintptr(sipiPage)) {
			return 0, fmt.Errorf("SIPI requires page tables below 4 GiB")
		}
	}
	if len(ids) > 0 {
		storeMMIO(base+0xf0, loadMMIO(base+0xf0)|0x100) // software-enable the BSP LAPIC
	}
	for i, id := range ids {
		bootSlot = &workers[i]
		if err := startAP(base, id, &workers[i]); err != nil {
			return 0, err
		}
	}
	if len(ids) > 0 {
		goos.Task = dispatch
		goos.ProcID = ProcessorID
		runtime.GOMAXPROCS(len(ids) + 1)
	}
	return len(ids) + 1, nil
}

// A firmware event can invalidate the map key between GetMemoryMap and
// ExitBootServices. After the first exit attempt only memory services are safe.
func exitBootServices() (*uefi.MemoryMap, error) {
	const invalidParameter = uint64(1)<<63 | 2
	const exitOffset = 0xe8
	for range 3 {
		m, err := x64.UEFI.Boot.GetMemoryMap()
		if err != nil {
			return nil, err
		}
		status := firmwareCall(x64.UEFI.SystemTable.BootServices+exitOffset,
			[]uint64{x64.UEFI.ImageHandle(), m.MapKey})
		switch status {
		case 0:
			return m, nil
		case invalidParameter:
			continue
		default:
			return nil, fmt.Errorf("EFI status %#x", status)
		}
	}
	return nil, fmt.Errorf("firmware memory map kept changing")
}

func sendIPI(base uintptr, id, command uint32) error {
	storeMMIO(base+0x310, id<<24)
	storeMMIO(base+0x300, command)
	deadline := time.Now().Add(time.Second)
	for loadMMIO(base+0x300)&(1<<12) != 0 {
		if time.Now().After(deadline) {
			return fmt.Errorf("AP %d IPI delivery timed out", id)
		}
	}
	return nil
}

func startAP(base uintptr, id uint32, m *mailbox) error {
	// INIT with level assert, followed by up to two startup IPIs.
	if err := sendIPI(base, id, 0x4500); err != nil {
		return err
	}
	time.Sleep(10 * time.Millisecond)
	vector := uint32(sipiPage >> 12)
	for range 2 {
		if err := sendIPI(base, id, 0x4600|vector); err != nil {
			return err
		}
		time.Sleep(200 * time.Microsecond)
		if atomic.LoadUint32(&m.ready) != 0 {
			return nil
		}
	}
	deadline := time.Now().Add(time.Second)
	for atomic.LoadUint32(&m.ready) == 0 {
		if time.Now().After(deadline) {
			return fmt.Errorf("AP %d did not enter long mode", id)
		}
	}
	return nil
}

// Called by runtime.newosproc, possibly without a P. Publish only scalar
// data, then release the waiting AP with an atomic store.
//
//go:nosplit
func dispatch(_, _, gp, fn unsafe.Pointer) {
	i := nextWorker.Add(1) - 1
	if i >= uint32(len(workers)) {
		panic("TamaGo requested more threads than online CPUs")
	}
	m := &workers[i]
	m.gp = uintptr(gp)
	m.pc = uintptr(fn)
	atomic.StoreUint32(&m.start, 1)
}
