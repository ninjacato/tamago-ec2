//go:build tamago && amd64

package bootstrap

import (
	"runtime"
	"sync/atomic"
	"time"

	"runtime/goos"

	"github.com/usbarmory/tamago/soc/amazon/ena"
)

// The device and NIC that carry the network stack, set once the stack is up.
var (
	netDev atomic.Pointer[ena.Device]
	netNIC atomic.Pointer[ena.NIC]
)

// NetworkCounters returns cumulative counters for the ENA interface: the
// driver's own packet, wakeup and register-write counts, CPU idle time, the
// device's events (keep-alives, link state, errors), the device's traffic
// and drop counts, and the EC2 allowance counters (packets EC2
// queued or dropped because the instance exceeded a limit of its type).
// Subtract two snapshots to measure an interval.
//
// The device counters cost one admin command each, about a millisecond. A
// counter group the device does not support is left out. It returns nil
// before the network is up.
func NetworkCounters() map[string]uint64 {
	nic, dev := netNIC.Load(), netDev.Load()
	if nic == nil || dev == nil {
		return nil
	}
	c := nic.Counters()
	m := map[string]uint64{
		"rx_packets":     c.RxPackets,
		"rx_oversize":    c.RxOversize,
		"tx_packets":     c.TxPackets,
		"tx_completed":   c.TxCompleted,
		"tx_drops":       c.TxDrops,
		"irq_wakes":      c.IRQWakes,
		"watchdog_wakes": c.WatchdogWakes,
		"watchdog_work":  c.WatchdogWork,
		"tx_doorbells":   c.TxDoorbells,
		"rx_doorbells":   c.RxDoorbells,
		"tx_unmasks":     c.TxUnmasks,
		"rx_unmasks":     c.RxUnmasks,
		"irqs":           isrHitsCount(),

		// CPU use over an interval is
		// 1 - idle_ns / (cpus * uptime_ns), from two snapshots.
		"idle_ns":   atomic.LoadUint64(&idleNS),
		"uptime_ns": uint64(goos.Nanotime()),
		"cpus":      uint64(runtime.GOMAXPROCS(0)),
	}
	// What the device has reported through its event queue. The device
	// sends a keep-alive every second; keep_alive_age_ms far above 1000
	// means the device or the driver's polling of it has stopped, and
	// after six seconds the driver resets the device.
	e := dev.Events()
	m["keep_alives"] = e.KeepAlives
	m["link_changes"] = e.LinkChanges
	m["device_errors"] = e.FatalErrors + e.ResetRequests
	m["device_warnings"] = e.Warnings
	// Times the driver reset the device to recover it, and attempts
	// that failed.
	m["device_resets"] = e.Resets
	m["device_reset_failures"] = e.ResetFailures
	if e.LinkKnown {
		m["link_up"] = 0
		if e.LinkUp {
			m["link_up"] = 1
		}
	}
	if !e.LastKeepAlive.IsZero() {
		m["keep_alive_age_ms"] = uint64(max(time.Since(e.LastKeepAlive), 0) / time.Millisecond)
	}
	if s, err := dev.GetBasicStats(); err == nil {
		m["dev_rx_packets"] = s.RxPackets
		m["dev_rx_bytes"] = s.RxBytes
		m["dev_rx_drops"] = s.RxDrops
		m["dev_tx_packets"] = s.TxPackets
		m["dev_tx_bytes"] = s.TxBytes
		m["dev_tx_drops"] = s.TxDrops
	}
	if s, err := dev.GetENIStats(); err == nil {
		m["bw_in_allowance_exceeded"] = s.BwInAllowanceExceeded
		m["bw_out_allowance_exceeded"] = s.BwOutAllowanceExceeded
		m["pps_allowance_exceeded"] = s.PpsAllowanceExceeded
		m["conntrack_allowance_exceeded"] = s.ConntrackAllowanceExceeded
		m["linklocal_allowance_exceeded"] = s.LinklocalAllowanceExceeded
	}
	return m
}
