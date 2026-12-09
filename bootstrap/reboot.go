//go:build tamago && amd64

package bootstrap

import (
	"errors"
	"log"
	"time"

	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
)

// Reboot restarts the machine: the firmware boots the same image again, as
// after an EC2 reboot of the instance. It does not return. Open connections
// are lost without notice to their peers.
//
// Bootstrap calls it when the network device has failed and resetting it
// did not bring it back (see ena.NIC.Run); a service that cannot reach the
// network has no other way to recover.
func Reboot(reason string) {
	log.Printf("RESULT: REBOOT build=%s reason=%q", buildStamp, reason)
	// Let the serial console drain.
	time.Sleep(500 * time.Millisecond)

	// The keyboard controller's reset line, which EC2 honours, then the
	// chipset's reset control register. A platform without one ignores
	// the write.
	outb(0x64, 0xfe)
	time.Sleep(200 * time.Millisecond)
	log.Printf("reboot: keyboard controller reset had no effect")
	outb(0xcf9, 0x02)
	outb(0xcf9, 0x06)
	time.Sleep(200 * time.Millisecond)
	log.Printf("reboot: reset control register had no effect")

	// The firmware's runtime service. It comes last because a call into
	// the firmware that goes wrong does not return.
	err := x64.UEFI.Runtime.ResetSystem(uefi.EfiResetCold)
	fatal("reboot failed: firmware ResetSystem returned: %v", err)
}

// ResetNetworkDevice makes the driver reset the network device and set its
// queues up again, as it does on its own when the device fails. The network
// pauses for the duration and frames in the device's queues are lost;
// connections stay open and TCP retransmits. It returns at once; the
// device_resets counter of NetworkCounters shows when the reset is done.
// It is meant for exercising the recovery path.
func ResetNetworkDevice() error {
	nic := netNIC.Load()
	if nic == nil {
		return errors.New("network is not up")
	}
	nic.RequestReset()
	return nil
}
