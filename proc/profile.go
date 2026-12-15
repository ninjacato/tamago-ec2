// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package proc

import (
	"sync/atomic"

	"github.com/ninjacato/tamago-ec2/ring3"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

// profSlots is the number of system calls the profile tells apart; the
// last slot takes every other number.
const profSlots = 32

// threadProf is where one thread's time went, in ticks of the time-stamp
// counter. Only the thread's goroutine adds to it.
type threadProf struct {
	user    atomic.Uint64
	yield   atomic.Uint64
	yields  atomic.Uint64
	calls   [profSlots]atomic.Uint64
	ticks   [profSlots]atomic.Uint64
	again   [profSlots]atomic.Uint64
	last    uint64
	padding [64]byte
}

// CallProfile is one system call's share of a Profile.
type CallProfile struct {
	Calls uint64 `json:"calls"`
	// Again counts the calls that returned ErrAgain.
	Again uint64 `json:"again,omitempty"`
	NS    uint64 `json:"ns"`
}

// Profile says where the time of a service's threads went, summed over the
// threads since the service started. Time between a thread's stays at
// ring 3 that belongs to no system call (interrupts, the switch itself) is
// in none of the fields.
type Profile struct {
	// UserNS is the time at ring 3.
	UserNS uint64 `json:"user_ns"`
	// YieldNS is the time the threads left their CPUs to the kernel's
	// other goroutines after an interrupt, a used-up time slice or a
	// socket call that found nothing to do.
	YieldNS uint64 `json:"yield_ns"`
	Yields  uint64 `json:"yields"`
	// Calls has the time in the kernel by system call. The wait call's
	// time is mostly time asleep.
	Calls map[string]CallProfile `json:"calls"`
}

var callNames = map[int]string{
	abi.SysWrite: "write", abi.SysExit: "exit", abi.SysThreadCreate: "thread-create",
	abi.SysThreadExit: "thread-exit", abi.SysWait: "wait", abi.SysWake: "wake",
	abi.SysRandom: "random", abi.SysListen: "listen", abi.SysAccept: "accept",
	abi.SysDial: "dial", abi.SysRecv: "recv", abi.SysSend: "send",
	abi.SysShutdown: "shutdown", abi.SysClose: "close", abi.SysSockAddrs: "addrs",
	abi.SysSockError: "sockerror", abi.SysDialName: "dial-name",
	abi.SysSockPeer: "peer", abi.SysToken: "token", profSlots - 1: "other",
}

// Profile returns the service's profile, or nil unless Config.Profile was
// set. Threads that have ended are not in it.
func (p *Process) Profile() *Profile {
	if !p.cfg.Profile {
		return nil
	}
	perMS := ring3.SliceTSC()
	if perMS == 0 {
		return nil
	}
	ns := func(ticks uint64) uint64 { return uint64(float64(ticks) * float64(abi.WaitShareNS) / float64(perMS)) }
	var user, yield, yields uint64
	var calls, ticks, again [profSlots]uint64
	for i := range p.threads {
		t := p.threads[i].Load()
		if t == nil || t.prof == nil {
			continue
		}
		user += t.prof.user.Load()
		yield += t.prof.yield.Load()
		yields += t.prof.yields.Load()
		for j := range calls {
			calls[j] += t.prof.calls[j].Load()
			ticks[j] += t.prof.ticks[j].Load()
			again[j] += t.prof.again[j].Load()
		}
	}
	out := &Profile{UserNS: ns(user), YieldNS: ns(yield), Yields: yields, Calls: map[string]CallProfile{}}
	for j, n := range calls {
		if n != 0 {
			out.Calls[callNames[j]] = CallProfile{Calls: n, Again: again[j], NS: ns(ticks[j])}
		}
	}
	return out
}
