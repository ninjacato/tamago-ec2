//go:build tamago && amd64

package bootstrap

import (
	"encoding/binary"
	"log"
	"runtime/goos"
	"sync/atomic"
	"unsafe"

	"github.com/usbarmory/tamago/soc/amazon/ena"
)

const (
	lapicSVRReg       uintptr = 0xfee000f0
	lapicLVTTimerReg  uintptr = 0xfee00320
	lapicTimerInitReg uintptr = 0xfee00380
	lapicTimerCurReg  uintptr = 0xfee00390
	lapicTimerDivReg  uintptr = 0xfee003e0

	lapicLVTMasked = 1 << 16
	lapicDivide16  = 0x3

	// idleTimerVector is the one-shot LAPIC timer vector that ends a halt.
	idleTimerVector = 0xf0

	// A CPU keeps looking for work for idleSpinNS after it last ran
	// something. The runtime has no hook to wake a halted CPU when another
	// CPU makes a goroutine runnable, so under load the CPUs must stay
	// awake to share work.
	idleSpinNS = 200_000
	// idleMaxHaltNS bounds one halt. A halted CPU still holds its P, and
	// only notices work queued by the other CPU, a stop-the-world request,
	// or a timer moved earlier by the other CPU when it wakes up.
	idleMaxHaltNS = 1_000_000
	// Deadlines closer than idleMinHaltNS are not worth a halt.
	idleMinHaltNS = 20_000
	// Two idle calls further apart than idleGapNS mean the CPU ran
	// something in between.
	idleGapNS = 50_000

	maxIdleCPUs = 64
)

// idleCPU is the idle bookkeeping of one CPU, found by the g0 of its M. Ms are
// never dropped on this runtime, so the g0 identifies the CPU for good.
type idleCPU struct {
	g0       atomic.Uintptr
	lastCall int64 // last time the scheduler reported nothing to run
	since    int64 // start of the current uninterrupted idle period
}

var (
	idleCPUs [maxIdleCPUs]idleCPU

	// lapicTicksPerMS is the LAPIC timer rate at divide-by-16.
	lapicTicksPerMS uint64

	// The APs run on the GDT from the SMP startup page, so they need IDT
	// gates with that code selector.
	apIDTStorage [4096 + 15]byte
	apIDTPointer [10]byte

	// ioPending is set by the interrupt handler of the ENA TX and RX
	// vectors, which all target the BSP. The handler may interrupt code
	// that holds scheduler locks, so it only stores this flag; the idle
	// hook turns it into a channel send from scheduler context.
	ioPending uint32
	ioEvents  = make(chan struct{}, 1)
)

// deliverIOWake hands a pending ENA interrupt to the receive loop. Any CPU
// may deliver. Notifications coalesce, which is fine because the receive loop
// drains both queues each time it wakes.
func deliverIOWake() {
	if atomic.LoadUint32(&ioPending) == 0 || atomic.SwapUint32(&ioPending, 0) == 0 {
		return
	}
	select {
	case ioEvents <- struct{}{}:
	default:
	}
}

// apCodeSelector is the flat 64-bit code segment in the GDT that the smp
// package gives every AP.
const apCodeSelector = 8

func currentG() uintptr
func interruptsEnabled() bool
func haltUntilInterrupt()
func idleTimerTrampolineAddr() uintptr
func apFaultAddr() uintptr
func ioTrampolineAddr() uintptr

// fillIDT writes interrupt gates for vectors first..255 into a 256-entry
// table. Vector 255 is the LAPIC spurious vector, which must not be
// acknowledged, and idleTimerVector only ends a halt.
func fillIDT(buf []byte, cs uint16, first int, handler uint64) {
	for v := first; v < 256; v++ {
		addr := handler
		switch v {
		case 255:
			addr = uint64(spuriousAddr())
		case idleTimerVector:
			addr = uint64(idleTimerTrampolineAddr())
		case int(ena.MSIXVectorBase) + 1, int(ena.MSIXVectorBase) + 2: // ENA TX and RX
			addr = uint64(ioTrampolineAddr())
		}
		setIDTGate(buf, v, cs, addr)
	}
}

// Gate descriptor layout (Intel SDM Vol 3A §6.14.1): offset[15:0], segment
// selector, IST (0 = stay on the current stack), type and attributes (0x8e =
// present, ring 0, interrupt gate), offset[31:16], offset[63:32], reserved.
func setIDTGate(buf []byte, v int, cs uint16, addr uint64) {
	entry := buf[v*16 : (v+1)*16]
	binary.LittleEndian.PutUint16(entry[0:], uint16(addr))
	binary.LittleEndian.PutUint16(entry[2:], cs)
	entry[4] = 0
	entry[5] = 0x8e
	binary.LittleEndian.PutUint16(entry[6:], uint16(addr>>16))
	binary.LittleEndian.PutUint32(entry[8:], uint32(addr>>32))
}

// setupIdleTimer measures the LAPIC timer rate and arms the BSP's timer LVT.
// It also builds the IDT the APs load the first time they go idle. Call on
// the BSP after the LAPIC is enabled and before interrupts are.
func setupIdleTimer() {
	write32(lapicTimerDivReg, lapicDivide16)
	write32(lapicLVTTimerReg, lapicLVTMasked|idleTimerVector)
	write32(lapicTimerInitReg, 0xffffffff)
	const window = 5_000_000
	start := goos.Nanotime()
	for goos.Nanotime()-start < window {
	}
	elapsed := uint64(0xffffffff - read32(lapicTimerCurReg))
	write32(lapicTimerInitReg, 0)
	lapicTicksPerMS = elapsed * 1_000_000 / window
	write32(lapicLVTTimerReg, idleTimerVector) // one-shot, unmasked

	addr := (uintptr(unsafe.Pointer(&apIDTStorage[0])) + 15) &^ uintptr(15)
	offset := addr - uintptr(unsafe.Pointer(&apIDTStorage[0]))
	buf := apIDTStorage[offset : offset+4096]
	for v := 0; v < 32; v++ {
		setIDTGate(buf, v, apCodeSelector, uint64(apFaultAddr()))
	}
	fillIDT(buf, apCodeSelector, 32, uint64(isrTrampolineAddr()))
	binary.LittleEndian.PutUint16(apIDTPointer[0:], 4095)
	binary.LittleEndian.PutUint64(apIDTPointer[2:], uint64(addr))
	log.Printf("idle: LAPIC timer %d ticks/ms", lapicTicksPerMS)
}

// installIdle hooks the scheduler's idle path, which delivers ENA interrupt
// wakeups and halts idle CPUs. Without a calibrated LAPIC timer the CPUs keep
// spinning, as in the stock UEFI port. Call once every CPU is running.
func installIdle() {
	haltWhenIdle = lapicTicksPerMS != 0
	goos.Idle = idle
}

var haltWhenIdle bool

// setupAPInterrupts runs on an AP the first time it goes idle. The AP still
// has interrupts disabled and its startup IDT, which only covers exceptions.
// It must not allocate, block or print.
func setupAPInterrupts() {
	idt_lidt(uintptr(unsafe.Pointer(&apIDTPointer[0])))
	write32(lapicSVRReg, 0x1ff) // software-enable, spurious vector 255
	write32(lapicTimerDivReg, lapicDivide16)
	write32(lapicLVTTimerReg, idleTimerVector)
	sti()
}

// idle is called by the scheduler, on the M's g0 and holding a P, whenever it
// finds nothing to run. pollUntil is the next timer deadline it knows of, or
// zero. Returning makes the scheduler look for work again.
func idle(pollUntil int64) {
	deliverIOWake()
	if !haltWhenIdle {
		return
	}

	g0 := currentG()
	var c *idleCPU
	for i := range idleCPUs {
		c = &idleCPUs[i]
		if owner := c.g0.Load(); owner == g0 || (owner == 0 && c.g0.CompareAndSwap(0, g0)) {
			break
		}
		c = nil
	}
	if c == nil {
		return
	}
	if !interruptsEnabled() {
		setupAPInterrupts()
	}

	now := goos.Nanotime()
	if now-c.lastCall > idleGapNS {
		c.since = now
	}
	c.lastCall = now
	if now-c.since < idleSpinNS {
		return
	}

	wait := int64(idleMaxHaltNS)
	if pollUntil != 0 && pollUntil-now < wait {
		wait = pollUntil - now
	}
	if wait < idleMinHaltNS {
		return
	}
	ticks := uint64(wait) * lapicTicksPerMS / 1_000_000
	if ticks == 0 {
		ticks = 1
	}

	// With interrupts off, nothing can fire between arming the timer and
	// the halt. haltUntilInterrupt enables them in the same instruction
	// boundary as the HLT, so an interrupt that is already pending ends
	// the halt at once instead of being lost.
	cli()
	if atomic.LoadUint32(&ioPending) != 0 {
		sti()
		deliverIOWake()
		return
	}
	write32(lapicTimerInitReg, uint32(ticks))
	haltUntilInterrupt()
	deliverIOWake()
	c.lastCall = goos.Nanotime()
}
