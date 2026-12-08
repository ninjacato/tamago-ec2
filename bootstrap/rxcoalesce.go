package bootstrap

import (
	"fmt"
	"runtime/goos"
	"strconv"
	"time"

	"github.com/usbarmory/tamago/soc/amazon/ena"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"github.com/ninjacato/tamago-ec2/internal/rxgro"
)

// rxCoalesce selects receive coalescing: consecutive TCP segments of a
// connection are merged into one packet before the stack sees them. The
// value is "off" or the longest time, in microseconds, that a segment may
// wait for the next one; with 0 only segments found in the same pass over
// the receive queue are merged. The wait matters when segments arrive more
// slowly than the receive loop handles them, as with one connection at MTU
// 9001. Set it with
// -ldflags "-X github.com/ninjacato/tamago-ec2/bootstrap.rxCoalesce=...".
var rxCoalesce = "50"

// rxIntrDelay and txIntrDelay are the interrupt moderation delays in
// microseconds given to the ENA device; "0" leaves its setting alone.
var (
	rxIntrDelay = "0"
	txIntrDelay = "0"
)

// intrDelay parses a moderation delay build setting.
func intrDelay(name, value string) uint16 {
	n, err := strconv.ParseUint(value, 10, 15)
	if err != nil {
		fatal("invalid %s %q", name, value)
	}
	return uint16(n)
}

// attachReceive connects nic's receive path to link.
func attachReceive(nic *ena.NIC, link *channel.Endpoint) error {
	r := rxgro.New(link)
	if rxCoalesce != "off" {
		us, err := strconv.ParseUint(rxCoalesce, 10, 16)
		if err != nil {
			return fmt.Errorf("invalid rxCoalesce %q", rxCoalesce)
		}
		r.Coalesce(time.Duration(us)*time.Microsecond, goos.Nanotime)
		nic.SetRxPollHandler(r.Poll)
	}
	nic.SetBorrowedRxHandler(r.Receive)
	return nil
}
