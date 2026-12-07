//go:build tamago && amd64

package smp

import (
	"fmt"
	"runtime"
	"time"

	"github.com/usbarmory/go-boot/uefi/x64"
)

func rendezvous(own, peer *uint32, budget uint64) uint32

// ProbeParallel runs two Go workers which must both enter a non-yielding
// handshake before either can finish. Each records its guest xAPIC ID while
// its peer is present. The TSC deadline keeps a failed probe from wedging a P.
func ProbeParallel() ([2]uint32, error) {
	var ids, flags [2]uint32
	if runtime.GOMAXPROCS(0) < 2 {
		return ids, fmt.Errorf("parallel probe requires two online vCPUs")
	}
	budget := uint64(float64(2*time.Second) / x64.AMD64.TimerMultiplier)
	results := make(chan uint32, 2)
	for i := range flags {
		go func() { results <- rendezvous(&flags[i], &flags[1-i], budget) }()
	}
	ids[0], ids[1] = <-results, <-results
	if ids[0] == ^uint32(0) || ids[1] == ^uint32(0) {
		return ids, fmt.Errorf("parallel handshake timed out")
	}
	if ids[0] == ids[1] {
		return ids, fmt.Errorf("both workers reported APIC ID %d", ids[0])
	}
	return ids, nil
}
