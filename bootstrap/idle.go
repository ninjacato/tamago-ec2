//go:build tamago && amd64

package bootstrap

import (
	"log"
	"runtime"
	"runtime/goos"
	"sync/atomic"

	"github.com/ninjacato/tamago-ec2/ring3"
)

const (
	lapicIDReg        uintptr = 0xfee00020
	lapicSVRReg       uintptr = 0xfee000f0
	lapicLVTTimerReg  uintptr = 0xfee00320
	lapicTimerInitReg uintptr = 0xfee00380
	lapicTimerCurReg  uintptr = 0xfee00390
	lapicTimerDivReg  uintptr = 0xfee003e0

	lapicLVTMasked = 1 << 16
	lapicDivide16  = 0x3

	// idleTimerVector is the one-shot LAPIC timer vector that ends a halt.
	idleTimerVector = 0xf0
	// idleWakeVector is the inter-processor interrupt that ends another
	// CPU's halt. idle_amd64.s sends it.
	idleWakeVector = 0xf1

	// A CPU keeps looking for work for idleSpinNS after it last ran
	// something, was woken by another CPU, or woke up to an ENA
	// interrupt, so under load, and between the packets of an exchange,
	// the CPUs stay awake. Waking a halted vCPU costs about 0.13 ms on
	// c6a, far more than on c5n.
	idleSpinNS = 200_000
	// idleMaxHaltNS bounds one halt. A halted CPU still holds its P. It is
	// woken for a stop-the-world request and for an ENA interrupt that the
	// other CPU is too busy to serve, but it only notices a goroutine made
	// runnable or a timer moved earlier by another CPU when it wakes up.
	// Waking it for those was measured and cost more than it gained: the
	// CPU that made the goroutine runnable usually runs it sooner itself.
	idleMaxHaltNS = 1_000_000
	// userSliceNS is the longest a thread stays at ring 3 while kernel
	// goroutines may be waiting for its CPU.
	userSliceNS = 1_000_000
	// Deadlines closer than idleMinHaltNS are not worth a halt.
	idleMinHaltNS = 20_000
	// Two idle calls further apart than idleGapNS mean the CPU ran
	// something in between.
	idleGapNS = 50_000

	maxIdleCPUs = 64
)

// idleNS is the time all CPUs together have spent with nothing to run:
// halted, or in the scheduler looking for work. A CPU that polls a device in
// a goroutine counts as busy.
var idleNS uint64

// idleCPU is the idle bookkeeping of one CPU, found by the g0 of its M. Ms are
// never dropped on this runtime, so the g0 identifies the CPU for good.
type idleCPU struct {
	g0       atomic.Uintptr
	lastCall int64  // last time the scheduler reported nothing to run
	since    int64  // start of the current uninterrupted idle period
	seenWake uint32 // wakeSeq at the last call that did not halt
	bsp      bool
}

// Halt states of a CPU, kept in haltState.
const (
	cpuAwake   = 0
	cpuHalting = 1 // about to halt or halted
	cpuWoken   = 2 // another CPU sent idleWakeVector
)

var (
	idleCPUs [maxIdleCPUs]idleCPU

	// haltState and haltAPIC are indexed like idleCPUs, and haltCount is
	// the number of slots in use. They are separate arrays because
	// wakeHaltedCPUs in idle_amd64.s walks them, also from the ENA
	// interrupt handler.
	haltState [maxIdleCPUs]uint32
	haltAPIC  [maxIdleCPUs]uint32
	haltCount uint32

	// wakeSeq counts goos.WakeIdle calls. A CPU only halts if it has not
	// moved since the scheduler last looked for work on that CPU.
	wakeSeq uint32

	// bspAPICID is the APIC ID of the CPU that takes the ENA interrupts.
	// bspIdleTSC is the time stamp counter at its last idle call, and
	// idleGapTSC is idleGapNS in counter ticks: the interrupt handler
	// uses them to tell whether that CPU is busy.
	//
	// The handler compares them as signed numbers, so bspHalted, far in
	// the future, always reads as idle.
	bspAPICID  uint32
	bspIdleTSC uint64
	idleGapTSC uint64

	// lapicTicksPerMS is the LAPIC timer rate at divide-by-16.
	lapicTicksPerMS uint64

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
func deliverIOWake() bool {
	if atomic.LoadUint32(&ioPending) == 0 || atomic.SwapUint32(&ioPending, 0) == 0 {
		return false
	}
	select {
	case ioEvents <- struct{}{}:
	default:
	}
	return true
}

// wakeIdle is goos.WakeIdle: the runtime calls it when a CPU waiting in idle
// may have something to do. It runs on any stack, with scheduler locks held.
//
//go:nosplit
func wakeIdle(urgent bool) {
	atomic.AddUint32(&wakeSeq, 1)
	if urgent {
		wakeHaltedCPUs()
		ring3.KickUserCPUs()
	}
}

const bspHalted = 1 << 62

func currentG() uintptr
func haltUntilInterrupt()
func wakeHaltedCPUs()
func rdtsc() uint64
func idleTimerTrampolineAddr() uintptr
func ioTrampolineAddr() uintptr

// setupIdleTimer measures the LAPIC timer rate and arms the BSP's timer LVT.
// Call on the BSP after the LAPIC is enabled and before interrupts are.
func setupIdleTimer() {
	bspAPICID = read32(lapicIDReg) >> 24
	write32(lapicTimerDivReg, lapicDivide16)
	write32(lapicLVTTimerReg, lapicLVTMasked|idleTimerVector)
	write32(lapicTimerInitReg, 0xffffffff)
	const window = 5_000_000
	start := goos.Nanotime()
	tsc := rdtsc()
	for goos.Nanotime()-start < window {
	}
	elapsed := uint64(0xffffffff - read32(lapicTimerCurReg))
	idleGapTSC = (rdtsc() - tsc) * idleGapNS / window
	write32(lapicTimerInitReg, 0)
	lapicTicksPerMS = elapsed * 1_000_000 / window
	write32(lapicLVTTimerReg, idleTimerVector) // one-shot, unmasked
	log.Printf("idle: LAPIC timer %d ticks/ms", lapicTicksPerMS)
}

// installIdle hooks the scheduler's idle path, which delivers ENA interrupt
// wakeups and halts idle CPUs. Without a calibrated LAPIC timer the CPUs keep
// spinning, as in the stock UEFI port. Call once every CPU is running.
func installIdle() {
	// Every CPU has started: nothing executes the page they started on
	// any more.
	ring3.SealBoot()
	haltWhenIdle = lapicTicksPerMS != 0
	// Threads at ring 3 run on every CPU. A stay there ends after
	// userSliceNS at the latest, through the same one-shot timer that
	// ends a halt, and at once when the runtime wants all goroutines
	// stopped.
	ring3.SetCPUs(runtime.GOMAXPROCS(0))
	if lapicTicksPerMS != 0 {
		ring3.SetTick(uint32(lapicTicksPerMS*userSliceNS/1_000_000), idleGapTSC*userSliceNS/idleGapNS)
		ring3.SetKick(idleWakeVector)
	}
	goos.WakeIdle = wakeIdle
	goos.Idle = idle
}

var haltWhenIdle bool

// setupAPInterrupts runs on an AP when the runtime gives it its thread,
// before any other Go code runs there (smp.APSetup). The AP has interrupts
// disabled and its startup IDT, which only covers exceptions;
// ring3.InstallCPU loads the descriptor and interrupt tables all CPUs use.
// It must not allocate, block or print.
//
//go:nosplit
func setupAPInterrupts() {
	ring3.InstallCPU()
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
	slot := 0
	for slot = range idleCPUs {
		c = &idleCPUs[slot]
		owner := c.g0.Load()
		if owner == g0 {
			break
		}
		if owner == 0 && c.g0.CompareAndSwap(0, g0) {
			// First idle call on this CPU.
			id := read32(lapicIDReg) >> 24
			haltAPIC[slot] = id
			c.bsp = id == bspAPICID
			for {
				n := atomic.LoadUint32(&haltCount)
				if n > uint32(slot) || atomic.CompareAndSwapUint32(&haltCount, n, uint32(slot)+1) {
					break
				}
			}
			break
		}
		c = nil
	}
	if c == nil {
		return
	}

	now := goos.Nanotime()
	if now-c.lastCall > idleGapNS {
		c.since = now
	} else {
		// Nothing ran since the last call: the scheduler was only
		// looking for work.
		atomic.AddUint64(&idleNS, uint64(now-c.lastCall))
	}
	c.lastCall = now
	if c.bsp {
		bspIdleTSC = rdtsc()
	}

	// Another CPU reported work since the scheduler last looked here.
	// Return so that it looks again; halt on a later call.
	seq := atomic.LoadUint32(&wakeSeq)
	if seq != c.seenWake {
		c.seenWake = seq
		return
	}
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
	//
	// The CPU announces the halt before it looks at wakeSeq and ioPending
	// one last time, and the other side updates those before it looks at
	// the announcement, so one of the two always notices the other.
	cli()
	atomic.StoreUint32(&haltState[slot], cpuHalting)
	if c.bsp {
		// An interrupt that ends the halt finds this CPU idle.
		bspIdleTSC = bspHalted
	}
	if atomic.LoadUint32(&wakeSeq) == seq && atomic.LoadUint32(&ioPending) == 0 {
		write32(lapicTimerInitReg, uint32(ticks))
		haltUntilInterrupt()
		write32(lapicTimerInitReg, 0)
		ring3.TimerChanged()
	} else {
		sti()
	}
	woken := atomic.SwapUint32(&haltState[slot], cpuAwake) == cpuWoken
	if deliverIOWake() {
		// The halt ended with work for the receive loop. More is
		// likely to follow, so spin again before the next halt.
		woken = true
	}
	c.lastCall = goos.Nanotime()
	atomic.AddUint64(&idleNS, uint64(c.lastCall-now))
	if c.bsp {
		bspIdleTSC = rdtsc()
	}
	if woken {
		c.since = c.lastCall
	}
}
