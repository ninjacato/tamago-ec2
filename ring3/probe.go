// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package ring3

import (
	"fmt"
	"sort"
	"sync"
	"time"
	"unsafe"
)

// Offsets of the stub's entry points in its code page.
const (
	stubLoop  = 0x00 // system calls for ever
	stubUD    = 0x10 // undefined instruction
	stubHLT   = 0x20 // privileged instruction
	stubCLI   = 0x30 // needs I/O privilege
	stubRead  = 0x40 // reads the address in RDI
	stubWrite = 0x50 // writes to the address in RDI
	stubEcho  = 0x70 // returns RDI+RSI, again after every re-entry
	stubSpin  = 0x80 // counts down, then makes a system call
	stubStack = 0x90 // pushes RAX and pops it into RBX
)

var stubCode = map[int][]byte{
	stubLoop:  {0x0f, 0x05, 0xeb, 0xfc},
	stubUD:    {0x0f, 0x0b},
	stubHLT:   {0xf4},
	stubCLI:   {0xfa},
	stubRead:  {0x48, 0x8b, 0x07, 0x0f, 0x05},
	stubWrite: {0xc6, 0x07, 0x00, 0x0f, 0x05},
	stubEcho:  {0x48, 0x8d, 0x04, 0x37, 0x0f, 0x05, 0xeb, 0xf8},
	stubSpin:  {0xb9, 0, 0, 0, 0, 0xff, 0xc9, 0x75, 0xfc, 0x0f, 0x05},
	stubStack: {0x50, 0x5b, 0x0f, 0x05},
}

// Check is one thing the probe tried and what happened.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Timing is the cost of one operation, from several rounds of N repetitions.
type Timing struct {
	Name     string  `json:"name"`
	MedianNS float64 `json:"median_ns"`
	MinNS    float64 `json:"min_ns"`
	MaxNS    float64 `json:"max_ns"`
	Rounds   int     `json:"rounds"`
	N        int     `json:"n"`
}

// Result is what Probe found.
type Result struct {
	// RanOn lists the CPUs that made stays at ring 3 during the probe.
	RanOn   []int    `json:"ran_on_cpus"`
	CPUs    int      `json:"cpus_set_up"`
	Info    CPUInfo  `json:"cpu_info"`
	Checks  []Check  `json:"checks"`
	Timings []Timing `json:"timings"`
	Passed  bool     `json:"passed"`
	Error   string   `json:"error,omitempty"`
}

var probeMu sync.Mutex

const (
	lapicISR      = 0xfee00100
	lapicIRR      = 0xfee00200
	lapicLVTTimer = 0xfee00320
	lapicTimerIni = 0xfee00380
	lapicTimerCur = 0xfee00390
)

// The helpers below must not be preempted between reading per-CPU state and
// using it, because a goroutine can continue on another CPU after any call
// to an ordinary function. They are nosplit and call only nosplit code, which
// leaves the scheduler no point to step in.

// ready returns the calling CPU's area if a stay can be made there.
//
//go:nosplit
func ready() *cpuArea {
	c := currentCPU()
	if c == nil || !interruptsOn() {
		return nil
	}
	return c
}

// stay runs the stub until it makes a system call or raises an exception.
// A device interrupt ends a stay; the stub is then entered again where it
// was, which needs the return instruction that restores every register.
//
//go:nosplit
func stay(c *cpuArea, r *Regs) {
	usePCID(c, r.CR3)
	sysret := r.Sysret
	for {
		enterUser(r)
		if r.Vector < 32 || r.Vector == VectorSyscall {
			break
		}
		r.Sysret = 0
	}
	r.Sysret = sysret
}

// enter runs one stay at ring 3 and returns the CPU it ran on, or -1 if the
// CPU is not set up for it.
//
//go:nosplit
func enter(r *Regs) int {
	c := ready()
	if c == nil {
		return -1
	}
	c.fastCount = 0
	stay(c, r)
	return int(c.index)
}

// usePCID enables process-context identifiers on the calling CPU if cr3
// asks to keep the translation cache, and makes the return to the kernel's
// page tables keep it or empty it likewise. The kernel's own page tables
// stay on identifier 0.
//
//go:nosplit
func usePCID(c *cpuArea, cr3 uint64) {
	if cr3>>63 == 0 {
		c.noFlush = 0
		return
	}
	if readCR4()&cr4PCIDE == 0 {
		writeCR4(readCR4() | cr4PCIDE)
	}
	c.noFlush = 1 << 63
}

// tripLoop enters ring 3 n times and comes back to Go each time.
//
//go:nosplit
func tripLoop(r *Regs, n int) int {
	c := ready()
	if c == nil {
		return -1
	}
	c.fastCount = 0
	for i := 0; i < n; i++ {
		stay(c, r)
	}
	return int(c.index)
}

// fastStay makes one stay during which the system-call entry answers n
// calls in assembly.
//
//go:nosplit
func fastStay(r *Regs, n, flags uint64) int {
	c := ready()
	if c == nil {
		return -1
	}
	c.fastFlags = flags
	c.fastCount = n + 1
	stay(c, r)
	c.fastCount = 0
	return int(c.index)
}

// timerState is what timerStay saw on the CPU's local interrupt controller.
type timerState struct {
	lvt       uint32
	left      uint32
	vector    uint64 // what ended the stay
	others    int    // stays that other devices' interrupts ended before
	pending   bool
	inService bool
}

// timerStay arms the CPU's one-shot timer and makes one stay, which the
// timer's interrupt should end; a second stay lets the stub finish.
//
//go:nosplit
func timerStay(r *Regs, ticks uint32, st *timerState) int {
	c := ready()
	if c == nil {
		return -1
	}
	st.lvt = read32(lapicLVTTimer)
	vector := st.lvt & 0xff
	if vector < 32 || st.lvt&(1<<16) != 0 || st.lvt&(3<<17) != 0 {
		return int(c.index)
	}
	c.fastCount = 0
	c.noFlush = 0
	c.tickUntil = 0
	write32(lapicTimerIni, ticks)
	// Another device's interrupt can end the stay first. Go on until
	// the timer's does, or the stub finishes.
	for {
		enterUser(r)
		st.vector = r.Vector
		if st.vector < 32 || st.vector == VectorSyscall || st.vector == uint64(vector) {
			break
		}
		st.others++
		r.Sysret = 0
	}
	st.left = read32(lapicTimerCur)
	if st.left != 0 {
		write32(lapicTimerIni, 0) // stop it
	}
	word, mask := uintptr(vector/32)*0x10, uint32(1)<<(vector%32)
	st.pending = read32(lapicIRR+word)&mask != 0
	st.inService = read32(lapicISR+word)&mask != 0
	if st.vector >= 32 && st.vector != VectorSyscall {
		stay(c, r)
	}
	return int(c.index)
}

type prober struct {
	u        *userSpace
	res      *Result
	cpus     map[int]bool
	notReady bool
}

// ran records the CPU a helper reported.
func (p *prober) ran(cpu int) {
	if cpu < 0 {
		p.notReady = true
		return
	}
	p.cpus[cpu] = true
}

func (p *prober) regs(entry int) Regs {
	return Regs{
		RIP:    userCodeVA + uint64(entry),
		RSP:    userStackVA + pageSize,
		RFLAGS: userFlags,
	}
}

func (p *prober) check(name string, ok bool, format string, args ...any) {
	p.res.Checks = append(p.res.Checks, Check{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
}

// fault runs the stub at entry and expects it to stop with an exception.
func (p *prober) fault(name string, r Regs, vector, errorCode, cr2 uint64) {
	p.ran(enter(&r))
	if r.Vector != 14 {
		r.CR2 = 0 // only a page fault sets it
	}
	ok := r.Vector == vector && r.Error == errorCode && r.CR2 == cr2
	p.check(name, ok, "vector=%d error=%#x cr2=%#x rip=%#x", r.Vector, r.Error, r.CR2, r.RIP)
}

func (p *prober) checks() {
	u := p.u

	r := p.regs(stubEcho)
	r.RDI, r.RSI = 40, 2
	p.ran(enter(&r))
	p.check("system call returns to the kernel with the registers of ring 3",
		r.Vector == VectorSyscall && r.RAX == 42 && r.RIP == userCodeVA+stubEcho+6,
		"vector=%#x rax=%d rip=%#x", r.Vector, r.RAX, r.RIP)

	r.RDI, r.Sysret = 100, 1
	p.ran(enter(&r))
	p.check("re-entry with SYSRET continues after the system call",
		r.Vector == VectorSyscall && r.RAX == 102, "vector=%#x rax=%d", r.Vector, r.RAX)

	r.RDI, r.Sysret = 200, 0
	p.ran(enter(&r))
	p.check("re-entry with IRET continues after the system call",
		r.Vector == VectorSyscall && r.RAX == 202, "vector=%#x rax=%d", r.Vector, r.RAX)

	r = p.regs(stubStack)
	r.RAX = 0x1122334455667788
	p.ran(enter(&r))
	p.check("ring 3 can use its stack",
		r.Vector == VectorSyscall && r.RBX == 0x1122334455667788 && r.RSP == userStackVA+pageSize,
		"vector=%#x rbx=%#x rsp=%#x", r.Vector, r.RBX, r.RSP)

	p.fault("undefined instruction at ring 3 raises #UD", p.regs(stubUD), 6, 0, 0)
	p.fault("HLT at ring 3 raises #GP", p.regs(stubHLT), 13, 0, 0)
	p.fault("CLI at ring 3 raises #GP", p.regs(stubCLI), 13, 0, 0)

	// A page fault's error code: 1 present, 2 write, 4 from ring 3,
	// 16 instruction fetch.
	kernelAddr := uint64(uintptr(unsafe.Pointer(&probeMu)))
	r = p.regs(stubRead)
	r.RDI = kernelAddr
	p.fault("ring 3 cannot read kernel memory", r, 14, 1|4, kernelAddr)

	r = p.regs(stubWrite)
	r.RDI = kernelAddr
	p.fault("ring 3 cannot write kernel memory", r, 14, 1|2|4, kernelAddr)

	r = p.regs(stubWrite)
	r.RDI = userCodeVA
	p.fault("ring 3 cannot write its own code", r, 14, 1|2|4, userCodeVA)

	r = p.regs(stubRead)
	r.RDI = UserBase + 2*pageSize
	p.fault("an unmapped page faults as not present", r, 14, 4, UserBase+2*pageSize)

	if u.noExec {
		r = p.regs(0)
		r.RIP = userStackVA
		p.fault("ring 3 cannot execute its stack", r, 14, 1|4|16, userStackVA)
	} else {
		p.check("ring 3 cannot execute its stack", false, "no-execute is not enabled in EFER")
	}

	// The same stay on the second set of page tables.
	before := readCR3()
	r = p.regs(stubEcho)
	r.RDI, r.RSI, r.CR3 = 7, 8, uint64(u.userRoot)
	p.ran(enter(&r))
	p.check("a stay on other page tables returns to the kernel's",
		r.Vector == VectorSyscall && r.RAX == 15 && readCR3() == before,
		"vector=%#x rax=%d cr3 before=%#x after=%#x", r.Vector, r.RAX, before, readCR3())

	p.interrupt()

	p.check("the kernel's per-CPU state is as before", kernelStateOK(), "")
}

// interrupt arms this CPU's timer and stays at ring 3 until well after it
// has fired. The interrupt then arrives at ring 3: the CPU switches to the
// stack named in the task state segment, the stay ends with the interrupt's
// vector, the handler acknowledges it, and a second stay continues the stub
// where it was.
func (p *prober) interrupt() {
	const name = "a device interrupt at ring 3 ends the stay, is handled, and the stub continues"
	code := (*[pageSize]byte)(unsafe.Pointer(p.u.code))
	for _, count := range []uint32{50_000_000, 400_000_000, 3_200_000_000} {
		code[stubSpin+1] = byte(count)
		code[stubSpin+2] = byte(count >> 8)
		code[stubSpin+3] = byte(count >> 16)
		code[stubSpin+4] = byte(count >> 24)
		r := p.regs(stubSpin)
		var st timerState
		start := time.Now()
		p.ran(timerStay(&r, 20_000, &st))
		total := time.Since(start)
		if r.Vector == 0 {
			p.check(name, false, "this CPU's timer is not set up as a one-shot interrupt: lvt=%#x", st.lvt)
			return
		}
		if st.vector == VectorSyscall {
			continue // the stub finished before the timer did; stay longer
		}
		p.check(name, st.vector == uint64(st.lvt&0xff) && r.Vector == VectorSyscall && r.RIP == userCodeVA+stubSpin+11 && !st.pending && !st.inService,
			"the stay ended with vector %#x (timer is %#x; %d other interrupts before), then vector %#x at rip %#x after %v; pending=%v in service=%v",
			st.vector, st.lvt&0xff, st.others, r.Vector, r.RIP, total, st.pending, st.inService)
		return
	}
	p.check(name, false, "the timer did not fire during the longest stay")
}

// kernelStateOK reports whether the calling CPU has its per-CPU pointer and
// no stay in progress.
//
//go:nosplit
func kernelStateOK() bool {
	c := currentCPU()
	return c != nil && thisCPU() == c && c.regs == 0 && c.kernelCR3 == 0 && c.fastCount == 0
}

func (p *prober) time(name string, n int, run func(n int)) {
	const rounds = 7
	run(n / 10) // warm up
	per := make([]float64, rounds)
	for i := range per {
		start := time.Now()
		run(n)
		per[i] = float64(time.Since(start).Nanoseconds()) / float64(n)
	}
	sort.Float64s(per)
	p.res.Timings = append(p.res.Timings, Timing{
		Name: name, MedianNS: per[rounds/2], MinNS: per[0], MaxNS: per[rounds-1], Rounds: rounds, N: n,
	})
}

// fast runs n system calls that the entry answers in assembly.
func (p *prober) fast(n int, flags, cr3 uint64) {
	r := p.regs(stubLoop)
	r.CR3 = cr3
	p.ran(fastStay(&r, uint64(n), flags))
}

// trips enters ring 3 n times and comes back to Go each time.
func (p *prober) trips(n int, sysret, cr3 uint64) {
	r := p.regs(stubLoop)
	r.CR3 = cr3
	p.ran(enter(&r))
	r.Sysret = sysret
	p.ran(tripLoop(&r, n))
}

func (p *prober) timings() {
	const fastN, tripN = 200_000, 100_000
	info := &p.res.Info
	root := uint64(p.u.userRoot)

	p.time("SYSCALL and SYSRET, answered in assembly", fastN, func(n int) { p.fast(n, 0, 0) })
	p.time("enter ring 3 with SYSRET, system call, back in Go", tripN, func(n int) { p.trips(n, 1, 0) })
	p.time("enter ring 3 with IRET, system call, back in Go", tripN, func(n int) { p.trips(n, 0, 0) })

	// Loading other page tables without process-context identifiers
	// empties the translation cache every time.
	p.time("SYSCALL and SYSRET + page tables switched twice, cache flushed", fastN,
		func(n int) { p.fast(n, fastSwitchCR3, root) })
	p.time("enter with SYSRET, back in Go + page tables switched twice, cache flushed", tripN,
		func(n int) { p.trips(n, 1, root) })

	// With identifiers the cache is kept. The stub's tables get number
	// 2 (threads of a Space use 1), and they never change, so whatever a
	// CPU still holds under that number is right. The CPUs that run this
	// keep the feature enabled.
	if info.Offered["pcid"] && readCR3()&0xfff == 0 {
		tagged := root | 2 | 1<<63
		p.time("SYSCALL and SYSRET + page tables switched twice, cache kept (PCID)", fastN,
			func(n int) { p.fast(n, fastSwitchCR3, tagged) })
		p.time("enter with SYSRET, back in Go + page tables switched twice, cache kept (PCID)", tripN,
			func(n int) { p.trips(n, 1, tagged) })
	}

	if info.hasIBPB() {
		p.time("SYSCALL and SYSRET + predictor barrier (IBPB)", fastN/10,
			func(n int) { p.fast(n, fastIBPB, 0) })
		p.time("predictor barrier (IBPB) alone", fastN/10, func(n int) { wrmsrLoop(0x49, 1, n) })
	}

	p.time("write the FS base register (thread pointer) with WRMSR", fastN, func(n int) { rewriteMSRLoop(msrFSBase, n) })

	// The register state a service thread carries. Without the operating
	// system bit for XSAVE, which the firmware leaves off, a program sees
	// no AVX and FXSAVE covers everything it can use.
	area := (*byte)(unsafe.Pointer((uintptr(unsafe.Pointer(&xsaveArea[0])) + 63) &^ 63))
	p.time("save and restore x87 and SSE state (FXSAVE, FXRSTOR), 512 bytes", fastN,
		func(n int) { fxsaveLoop(area, n) })
	if mask, size := xsaveRun(area, 0); mask != 0 {
		p.time(fmt.Sprintf("save and restore the extended state in use (XSAVE, XRSTOR), %d bytes, components %#x", size, mask),
			fastN, func(n int) { xsaveRun(area, n) })
	}
}

// xsaveRun saves and restores the extended register state n times and
// returns the components covered and their size. It returns zero if the CPU
// has no XSAVE or the state does not fit the buffer.
//
// The firmware leaves the feature disabled. It is enabled for the duration
// of the call only, because the Go runtime has already decided which
// instructions to use and the other CPUs would not follow.
//
//go:nosplit
func xsaveRun(area *byte, n int) (mask uint64, size int) {
	if max, _, _, _ := cpuid(0, 0); max < 0xd {
		return 0, 0
	}
	if _, _, c, _ := cpuid(1, 0); c>>26&1 == 0 {
		return 0, 0
	}
	lo, _, _, hi := cpuid(0xd, 0)
	// x87, SSE, AVX and the three parts of AVX-512.
	mask = (uint64(hi)<<32 | uint64(lo)) & 0xe7
	if mask&0xe0 != 0xe0 || mask&4 == 0 {
		mask &^= 0xe0
	}
	cr4 := readCR4()
	enabled := cr4&(1<<18) != 0
	var before uint64
	if enabled {
		before = xgetbv0()
	} else {
		writeCR4(cr4 | 1<<18)
	}
	xsetbv0(mask)
	_, b, _, _ := cpuid(0xd, 0)
	size = int(b)
	if size > len(xsaveArea)-64 {
		mask, size = 0, 0
	} else if n > 0 {
		xsaveLoop(area, mask, n)
	}
	if enabled {
		xsetbv0(before)
	} else {
		writeCR4(cr4)
	}
	return mask, size
}

var xsaveArea [16<<10 + 64]byte

// Probe enters ring 3, checks that every way back into
// the kernel works, and measures what the crossings cost. It changes the
// page tables once, by adding the stub's pages at UserBase.
func Probe() Result { return probe(true) }

// ProbeChecks is Probe without the measurements.
func ProbeChecks() Result { return probe(false) }

func probe(timings bool) (res Result) {
	probeMu.Lock()
	defer probeMu.Unlock()

	res.Info = ReadCPUInfo()
	res.CPUs = CPUs()
	if !res.Info.Offered["syscall"] {
		res.Error = "the CPU has no SYSCALL instruction"
		return
	}
	u, err := setupUserSpace()
	if err != nil {
		res.Error = err.Error()
		return
	}
	code := (*[pageSize]byte)(unsafe.Pointer(u.code))
	for at, b := range stubCode {
		copy(code[at:], b)
	}

	p := &prober{u: u, res: &res, cpus: map[int]bool{}}
	p.checks()
	res.Passed = !p.notReady
	for _, c := range res.Checks {
		res.Passed = res.Passed && c.OK
	}
	if res.Passed && timings {
		p.timings()
	}
	for cpu := range p.cpus {
		res.RanOn = append(res.RanOn, cpu)
	}
	sort.Ints(res.RanOn)
	if p.notReady {
		res.Passed = false
		res.Error = "a CPU without its descriptor table or with interrupts off ran the probe"
	}
	return
}
