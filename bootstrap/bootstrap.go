// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package bootstrap initializes bare-metal Go on an AWS EC2
// instance via UEFI, brings up AWS Nitro's ENA NIC, DHCPs an IP from
// the VPC, and serves HTTP diagnostics on port 80.
package bootstrap

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
	"github.com/usbarmory/tamago/dma"
	"github.com/usbarmory/tamago/soc/amazon/ena"
	"github.com/usbarmory/tamago/soc/intel/pci"
	vnet "github.com/usbarmory/virtio-net"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/ninjacato/tamago-ec2/certs"
	"github.com/ninjacato/tamago-ec2/dhcp"
	"github.com/ninjacato/tamago-ec2/internal/ssmenv"
	"github.com/ninjacato/tamago-ec2/internal/tcpseg"
	"github.com/ninjacato/tamago-ec2/ring3"
	"github.com/ninjacato/tamago-ec2/smp"
)

// assumedTSCHzUnderTCG is the TSC frequency to assume when running
// under QEMU TCG (which advertises a bogus or missing TSC frequency).
// On real EC2 hardware the TimerMultiplier is calibrated from CPUID
// leaf 0x16 and this constant is unused.
const assumedTSCHzUnderTCG = 2_000_000_000

func fixTSCIfBroken() {
	mult := x64.AMD64.TimerMultiplier
	if mult > 0 && mult < 10 {
		return
	}
	x64.AMD64.TimerMultiplier = float64(1e9) / float64(assumedTSCHzUnderTCG)
	if t, err := x64.RTC.Now(); err == nil {
		x64.AMD64.SetTime(t.UnixNano())
	}
	log.Printf("fixTSCIfBroken: overrode TimerMultiplier %v → %v (assuming TCG %d Hz)",
		mult, x64.AMD64.TimerMultiplier, assumedTSCHzUnderTCG)
}

var bootMode = "http"

// Set by the image build for services using /application/<service>.
var ssmService string

// Run initializes networking and diagnostics and invokes start once the guest is ready.
// A nil callback selects the standalone diagnostics or serial boot demo.
func Run(start func()) {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.SetOutput(os.Stdout)
	_ = x64.UEFI.Boot.SetWatchdogTimer(0)
	if bootMode == "serial" {
		serialWriteString("RESULT: SERIAL_READY build=" + buildStamp + "\n")
	}
	fixTSCIfBroken()

	log.Printf("tamago-ec2: %s/%s %s build=%s", runtime.GOOS, runtime.GOARCH, runtime.Version(), buildStamp)

	dev := ena.Find()
	if dev != nil {
		reserveDMA()
	}
	reserveService()
	runtimeWrite = writeCOM1
	var memoryMap *uefi.MemoryMap
	var pciRows string
	online, err := smp.StartWithBSPSetup(func(finalMap *uefi.MemoryMap) error {
		memoryMap = finalMap
		if dev != nil {
			if err := setupENABars(dev); err != nil {
				return err
			}
		}
		pciRows = pciStatusRows()
		setupBSPInterrupts()
		return nil
	})
	if err != nil {
		fatal("RESULT: SMP_FAIL build=%s err=%v", buildStamp, err)
		return
	}
	log.Printf("RESULT: SMP_READY build=%s online=%d gomaxprocs=%d", buildStamp, online, runtime.GOMAXPROCS(0))
	installIdle()
	if dev == nil {
		if bootMode != "serial" {
			fatal("no ENA device found")
		}
		halt()
		return
	}

	// Initialize readless MMIO BEFORE any register reads. The ENA
	// device's admin-queue handshake requires register access via the
	// readless protocol (host posts a read request, device returns the
	// answer via DMA) rather than direct MMIO loads.
	if err := dev.ReadlessInit(); err != nil {
		fatal("ReadlessInit: %v", err)
	}
	log.Printf("readless MMIO initialized")

	dev.ReadCapabilities()
	log.Printf("CAPS: dma_width=%d reset_timeout=%v admin_cmd_to=%v",
		dev.DMAWidth, dev.ResetTimeout, dev.AdminCmdTO)

	if err := dev.Reset(ena.ResetNormal); err != nil {
		fatal("reset: %v", err)
	}
	log.Printf("reset OK")

	if err := dev.AdminInit(); err != nil {
		fatal("admin init: %v", err)
	}

	// The device answers according to how the driver describes itself,
	// so the host attributes go first, as in Linux.
	if err := dev.SetHostAttrConfig(); err != nil {
		log.Printf("ENA host attributes not accepted: %v", err)
	}
	attr, err := dev.GetDeviceAttrs()
	if err != nil {
		fatal("GET_FEATURE(DEVICE_ATTRS): %v", err)
	}
	mac := net.HardwareAddr(attr.MAC[:])
	log.Printf("mac=%v", mac)
	log.Printf("ENA device: impl=0x%x version=0x%x features=0x%x capabilities=0x%x",
		attr.ImplID, attr.DeviceVersion, attr.SupportedFeatures, attr.Capabilities)
	// Events from the device: link changes, keep-alives, warnings and
	// errors. The receive loop reads them (ena.Device.PollEvents).
	if sup, _, err := dev.GetAENQConfig(); err != nil {
		log.Printf("ENA events not available: %v", err)
	} else if err := dev.SetAENQConfig(ena.AENQGroupsDefault & sup); err != nil {
		log.Printf("ENA events not enabled: %v", err)
	}
	// The lease decides the MTU later; until then, and for DHCP itself,
	// the standard one applies.
	if err := dev.SetMTU(standardMTU); err != nil {
		log.Printf("SetMTU(%d): %v", standardMTU, err)
	}
	maxMTU := standardMTU
	if n, err := strconv.Atoi(mtuLimit); err != nil || n < standardMTU {
		fatal("invalid mtuLimit %q", mtuLimit)
	} else if maxMTU = min(n, int(attr.MaxMTU)); maxMTU < standardMTU {
		fatal("device maximum MTU is %d", attr.MaxMTU)
	}
	// One buffer per ring slot holds a whole frame in either direction.
	bufSize := uint16((maxMTU + header.EthernetMinimumSize + 2047) &^ 2047)
	log.Printf("init done; device max MTU %d, limit %d, buffers %d bytes", attr.MaxMTU, maxMTU, bufSize)

	rxDepth, txDepth := ringDepths(dev)
	log.Printf("ENA rings: rx=%d tx=%d", rxDepth, txDepth)
	nic, err := ena.NewNIC(dev, ena.NICConfig{
		RxDepth:      rxDepth,
		TxDepth:      txDepth,
		RxBufSize:    bufSize,
		TxBufSize:    bufSize,
		IOInterrupts: ioEvents,
		RxIntrDelay:  intrDelay("rxIntrDelay", rxIntrDelay),
		TxIntrDelay:  intrDelay("txIntrDelay", txIntrDelay),
	})
	if err != nil {
		fatal("NewNIC: %v", err)
	}

	// Switch from readless to direct MMIO reads for the TX/RX loop.
	// Readless is required during init but AENQ_TAIL readless times
	// out on c5n VFs (device firmware doesn't service it for that
	// register), and the 200 ms timeout per read would starve the
	// TX loop.
	dev.DisableReadless()
	dhcp.Logf = ena.RingLog.Logf
	runDone := make(chan error, 1)
	go func() {
		err := nic.Run()
		log.Printf("RESULT: ENA_RUN_EXIT build=%s err=%v", buildStamp, err)
		if err != nil && netNIC.Load() != nil {
			// The driver resets a failed device on its own and
			// only returns an error when that did not help. The
			// network is gone for good; start over.
			Reboot("network device failed: " + err.Error())
		}
		runDone <- err
	}()
	log.Printf("NIC ready; running DHCP")

	lease, err := dhcp.Run(nic, mac, 30*time.Second)
	sts := dev.Read32(ena.RegDevSts)
	if err != nil {
		nic.Stop()
		if runErr := <-runDone; runErr != nil {
			ena.RingLog.Logf("ena.NIC.Run: %v", runErr)
		}
		log.Printf("RESULT: DHCP_FAIL err=%v DEV_STS=0x%x isr=%d",
			err, sts, isrHitsCount())
		ena.RingLog.Flush(func(s string) { log.Printf("[r] %s", s) })
		fatal("DHCP failed")
	}
	log.Printf("RESULT: DHCP_OK ip=%v/%d gw=%v dns=%v server=%v DEV_STS=0x%x",
		lease.IP, lease.Prefix, lease.Gateway, lease.DNS, lease.Server, sts)

	// EC2 announces 9001 in the lease; all traffic inside a VPC can use
	// it. TCP peers elsewhere see it through the MSS and path-MTU
	// discovery.
	mtu := standardMTU
	if lease.MTU >= standardMTU {
		mtu = min(lease.MTU, maxMTU)
	}
	if err := dev.SetMTU(uint32(mtu)); err != nil {
		log.Printf("SetMTU(%d): %v; staying at %d", mtu, err, standardMTU)
		mtu = standardMTU
	}
	log.Printf("MTU %d (lease %d, limit %d)", mtu, lease.MTU, maxMTU)

	iface, err := bringUpNetstack(nic, mac, lease, uint32(mtu))
	if err != nil {
		nic.Stop()
		if runErr := <-runDone; runErr != nil {
			ena.RingLog.Logf("ena.NIC.Run: %v", runErr)
		}
		log.Printf("RESULT: NETSTACK_FAIL err=%v", err)
		ena.RingLog.Flush(func(s string) { log.Printf("[r] %s", s) })
		fatal("netstack failed")
	}
	net.SocketFunc = iface.Socket
	SetServiceStack(iface.Stack)
	netDev.Store(dev)
	netNIC.Store(nic)
	dns := lease.DNS
	if !dns.IsValid() {
		dns = lease.Gateway
	}
	net.SetDefaultNS([]string{net.JoinHostPort(dns.String(), "53")})
	log.Printf("netstack ready: dns=%v", dns)

	if bootMode == "serial" {
		log.Printf("RESULT: NETWORK_READY ip=%v build=%s", lease.IP, buildStamp)
	}

	md := imds.New(imds.Options{EnableFallback: aws.FalseTernary})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	location, err := md.GetRegion(ctx, &imds.GetRegionInput{})
	if err != nil {
		cancel()
		fatal("RESULT: RDS_ROOTS_FAIL build=%s: get EC2 region: %v", buildStamp, err)
		return
	}
	region := location.Region
	count, err := certs.InstallRegionalRoots(ctx, region)
	cancel()
	if err != nil {
		fatal("RESULT: RDS_ROOTS_FAIL build=%s region=%s err=%v", buildStamp, region, err)
		return
	}
	log.Printf("RESULT: RDS_ROOTS_OK build=%s region=%s roots=%d", buildStamp, region, count)

	if bootMode == "serial" && start == nil {
		fatal("ENA receive loop stopped: %v", <-runDone)
		return
	}

	log.Printf("starting HTTP server on :80")
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		log.Printf("HTTP listen: %v", err)
		halt()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.Handle("/debug/pprof/allocs", pprof.Handler("allocs"))
	mux.Handle("/debug/pprof/block", pprof.Handler("block"))
	mux.Handle("/debug/pprof/goroutine", pprof.Handler("goroutine"))
	mux.Handle("/debug/pprof/heap", pprof.Handler("heap"))
	mux.Handle("/debug/pprof/mutex", pprof.Handler("mutex"))
	mux.Handle("/debug/pprof/threadcreate", pprof.Handler("threadcreate"))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		serveStatusPage(w, r, dev, memoryMap, pciRows, mac, lease)
	})
	log.Printf("RESULT: HTTP_READY url=http://%v:80/", lease.IP)
	if start != nil {
		go func() {
			if ssmService != "" {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				count, err := ssmenv.Load(ctx, md, region, ssmService)
				cancel()
				if err != nil {
					log.Printf("RESULT: SERVICE_CONFIG_FAIL build=%s err=%v", buildStamp, err)
					return
				}
				log.Printf("RESULT: SERVICE_CONFIG_OK build=%s service=%s parameters=%d", buildStamp, ssmService, count)
			}
			log.Printf("RESULT: SERVICE_STARTING build=%s", buildStamp)
			start()
		}()
	}
	fatal("HTTP server stopped: %v", http.Serve(ln, mux))
}

// ringDepth matches the Linux ena driver's default ring size. A deep RX ring
// absorbs bursts that arrive while the poll goroutine is descheduled or the
// collector is running; a deep TX ring lets a whole TCP window be queued.
const ringDepth = 1024

// fallbackRingDepth is used when the device won't report its limits.
const fallbackRingDepth = 64

// ringDepths returns power-of-two RX and TX ring depths, at most ringDepth,
// that fit the limits the device advertises.
func ringDepths(dev *ena.Device) (rx, tx uint16) {
	limits, err := dev.GetMaxQueuesExt()
	if err != nil {
		log.Printf("GET_FEATURE(MAX_QUEUES_EXT): %v; using %d-entry rings", err, fallbackRingDepth)
		return fallbackRingDepth, fallbackRingDepth
	}
	fit := func(limits ...uint32) uint16 {
		depth := uint32(ringDepth)
		for _, limit := range limits {
			for depth > limit && depth > 1 {
				depth >>= 1
			}
		}
		return uint16(depth)
	}
	return fit(limits.MaxRxSQDepth, limits.MaxRxCQDepth), fit(limits.MaxTxSQDepth, limits.MaxTxCQDepth)
}

func reserveDMA() {
	// Allocate DMA memory above 4 GiB via UEFI.
	// We try AllocateAddress at 0x1_0000_0000 (4 GiB); if that fails
	// (address in use), fall back to the heap-based allocator.
	// Two rings of up to 1024 packet buffers, each large enough for a
	// 9001-byte MTU frame (10 KiB), take 20 MiB; the rest covers the
	// descriptor rings, admin queues and alignment.
	const dmaBytes = 24 * 1024 * 1024
	highDMA := uint64(0x1_00000000)
	dmaRegion = ring3.Region{Addr: highDMA, Size: dmaBytes}
	if err := x64.UEFI.Boot.AllocatePages(
		uefi.AllocateAddress, uefi.EfiLoaderData,
		dmaBytes, highDMA,
	); err != nil {
		dmaRegion = ring3.Region{}
		log.Printf("high DMA alloc at 0x%x failed (%v); falling back to heap DMA", highDMA, err)
		if err2 := x64.AllocateDMA(dmaBytes); err2 != nil {
			fatal("AllocateDMA: %v", err2)
		}
		log.Printf("DMA region: heap-based (below 4 GiB)")
	} else {
		if err := dma.Init(uint(highDMA), dmaBytes); err != nil {
			fatal("dma.Init(0x%x, %d): %v", highDMA, dmaBytes, err)
		}
		log.Printf("DMA region: 0x%x (%d bytes)", highDMA, dmaBytes)
	}
}

// Setup runs after the firmware has released ENA and before the APs start.
// The pinned ENA MSI-X implementation addresses APIC ID zero explicitly.
func setupENABars(dev *ena.Device) error {
	if smp.ProcessorID() != 0 {
		return fmt.Errorf("ENA MSI-X requires BSP APIC ID 0")
	}
	log.Printf("found ENA: PCI %04x:%04x slot=%d",
		dev.PCI.Vendor, dev.PCI.Device, dev.PCI.Slot)

	dev.EnableBusMaster()
	if vecs := dev.EnableMSIX(); vecs > 0 {
		log.Printf("MSI-X enabled (%d vectors)", vecs)
	} else {
		log.Printf("no MSI-X capability found")
	}

	// The registers the driver uses: the device's first memory range and
	// the one that holds the interrupt table.
	deviceRegions = append(deviceRegions, barRegion(dev.PCI, 0))
	if bir, _, tableAddr := dev.MSIXTableBase(); tableAddr != 0 && bir != 0 {
		deviceRegions = append(deviceRegions, barRegion(dev.PCI, bir))
	}

	// MTRR already covers BAR0 as UC on c5n; PTE fix is belt-and-suspenders.
	setPTEUncached(dev.BaseAddr())
	if _, _, tableAddr := dev.MSIXTableBase(); tableAddr != 0 {
		setPTEUncached(uintptr(tableAddr))
	}

	return nil
}

func setupBSPInterrupts() {
	// Legacy interrupt sources from the firmware's time (timer, keyboard,
	// clock) must not reach the new interrupt table.
	cli()
	maskPIC()
	registerInterruptHandlers()
	if !ring3.InstallCPU() {
		log.Printf("ring3: no descriptor table for the boot CPU")
	}
	// From here on a nil pointer dereference is a page fault, which the
	// handlers just installed report before they reset the machine.
	protectMemory()
	maskAllIOAPIC()
	x64.AMD64.LAPIC.Enable()
	maskAllLAPICLVT()
	setLAPICSpuriousVector()
	setupIdleTimer()
	smp.APSetup = setupAPInterrupts
	sti()
}

// standardMTU is the Ethernet IP MTU every path supports.
const standardMTU = 1500

// mtuLimit caps the MTU taken from the DHCP lease; EC2 offers 9001. Set it
// with -ldflags "-X github.com/ninjacato/tamago-ec2/bootstrap.mtuLimit=1500"
// to keep standard frames.
var mtuLimit = "9001"

// bringUpNetstack creates the stack on nic. mtu is the IP MTU, without the
// Ethernet header.
func bringUpNetstack(nic *ena.NIC, mac net.HardwareAddr, lease *dhcp.Lease, mtu uint32) (*vnet.Interface, error) {
	s := stack.New(vnet.DefaultStackOptions)
	iface := &vnet.Interface{Stack: s, NICID: vnet.NICID}

	linkAddr, err := tcpip.ParseMACAddress(mac.String())
	if err != nil {
		return nil, fmt.Errorf("ParseMACAddress %q: %w", mac, err)
	}
	link := channel.New(256, mtu, linkAddr)
	link.LinkEPCapabilities |= stack.CapabilityResolutionRequired
	switch txSegmentation {
	case "off":
	case "stack":
		link.SupportedGSOKind = stack.GVisorGSOSupported
	case "link":
		link.SupportedGSOKind = stack.HostGSOSupported
	default:
		return nil, fmt.Errorf("unknown txSegmentation %q", txSegmentation)
	}
	log.Printf("TCP transmit segmentation: %s", txSegmentation)
	iface.Link = link

	if tcpErr := s.CreateNIC(iface.NICID, link); tcpErr != nil {
		return nil, fmt.Errorf("CreateNIC: %v", tcpErr)
	}
	pa := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(lease.IP.AsSlice()).To4(),
			PrefixLen: lease.Prefix,
		},
	}
	if tcpErr := s.AddProtocolAddress(iface.NICID, pa, stack.AddressProperties{}); tcpErr != nil {
		return nil, fmt.Errorf("AddProtocolAddress: %v", tcpErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: pa.AddressWithPrefix.Subnet(), NIC: iface.NICID},
		{
			Destination: header.IPv4EmptySubnet,
			Gateway:     tcpip.AddrFromSlice(lease.Gateway.AsSlice()).To4(),
			NIC:         iface.NICID,
		},
	})
	if err := iface.EnableICMP(); err != nil {
		return nil, fmt.Errorf("EnableICMP: %w", err)
	}

	if err := attachReceive(nic, link); err != nil {
		return nil, err
	}
	log.Printf("TCP receive coalescing: %s", rxCoalesce)
	notifier := &enaTxNotifier{link: link, nic: nic, srcMAC: mac}
	notifier.queueFrame = func(headers []byte, payload [][]byte) bool {
		if nic.QueueTxParts(headers, payload) {
			notifier.queued = true
		}
		return true
	}
	link.AddNotify(notifier)
	return iface, nil
}

// txSegmentation selects where a large TCP write is cut into frames. Set it
// with -ldflags "-X github.com/ninjacato/tamago-ec2/bootstrap.txSegmentation=...".
//
//   - "off": the TCP sender produces one packet per frame.
//   - "stack": the TCP sender works on segments of up to 32 KiB and splits
//     them as it hands them to the IP layer (gVisor's software GSO).
//   - "link": the stack hands down TCP packets of up to 32 KiB and
//     WriteNotify cuts them into frames, so the stack's TCP, IP and link
//     layers run once per large packet.
var txSegmentation = "link"

type enaTxNotifier struct {
	link     *channel.Endpoint
	nic      *ena.NIC
	srcMAC   net.HardwareAddr
	draining atomic.Bool

	// Used only by the goroutine that holds draining.
	seg        tcpseg.Segmenter
	queued     bool
	queueFrame func(headers []byte, payload [][]byte) bool
}

// WriteNotify runs in the sender's goroutine each time the stack queues a
// packet. One caller at a time drains the queue into the TX ring and rings the
// doorbell once for everything it moved; concurrent callers leave their packet
// for that drainer rather than waiting on it.
func (n *enaTxNotifier) WriteNotify() {
	for n.draining.CompareAndSwap(false, true) {
		n.queued = false
		for pkt := n.link.Read(); pkt != nil; pkt = n.link.Read() {
			var eth [header.EthernetMinimumSize]byte
			copy(eth[:6], pkt.EgressRoute.RemoteLinkAddress)
			copy(eth[6:12], n.srcMAC)
			binary.BigEndian.PutUint16(eth[12:], uint16(pkt.NetworkProtocolNumber))
			switch pkt.GSOOptions.Type {
			case stack.GSOTCPv4, stack.GSOTCPv6:
				// Only with txSegmentation "link": a TCP packet that
				// may exceed one frame and whose checksum is ours to
				// complete.
				n.seg.Segment(pkt, eth[:], n.queueFrame)
			default:
				if n.nic.QueueTxParts(eth[:], pkt.AsSlices()) {
					n.queued = true
				}
			}
			pkt.DecRef()
		}
		if n.queued {
			n.nic.FlushTx()
		}
		n.draining.Store(false)
		// A packet queued after our last Read saw draining set and
		// returned; pick it up now.
		if n.link.NumQueued() == 0 {
			return
		}
	}
}

// buildStamp is set by `go build -ldflags "-X github.com/ninjacato/tamago-ec2/bootstrap.buildStamp=..."`.
// It's a UTC compile timestamp so every boot's log makes clear which
// build is actually running.
var buildStamp = "dev"

// BuildStamp identifies the running image.
func BuildStamp() string { return buildStamp }

// binarySizeStr is set by ldflags: -X github.com/ninjacato/tamago-ec2/bootstrap.binarySizeStr=$(stat -c%s ...).
var binarySizeStr = "0"
var binarySize int

func init() {
	for _, c := range binarySizeStr {
		if c >= '0' && c <= '9' {
			binarySize = binarySize*10 + int(c-'0')
		}
	}
}

// fatal logs a message, gives the serial console a moment to flush, and
// then halts. We don't reboot: re-running the same broken binary just
// floods the console with the same failure. The user can terminate the
// instance once they've read the message.
func fatal(format string, args ...any) {
	log.Printf("FATAL: "+format, args...)
	time.Sleep(500 * time.Millisecond)
	halt()
}

// halt spins forever, keeping the serial console reachable.
func halt() {
	for {
		time.Sleep(time.Second)
	}
}

func pciStatusRows() string {
	var rows strings.Builder
	for _, d := range pci.Devices(0) {
		class := d.Read(0, 0x08) >> 16
		bar0 := d.BaseAddress(0)
		bar2 := d.BaseAddress(2)
		fmt.Fprintf(&rows, "<tr><td>%d</td><td>%04x</td><td>%04x</td><td>%04x</td><td>0x%x</td><td>0x%x</td></tr>",
			d.Slot, d.Vendor, d.Device, class, bar0, bar2)
	}
	return rows.String()
}

func serveStatusPage(w http.ResponseWriter, r *http.Request, dev *ena.Device, memMap *uefi.MemoryMap, pciRows string, mac net.HardwareAddr, lease *dhcp.Lease) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	p := func(f string, a ...any) { fmt.Fprintf(w, f, a...) }

	p("<html><head><title>tamago-ec2</title>")
	p("<style>body{font-family:monospace;background:#111;color:#0f0;padding:20px}")
	p("h2{color:#0a0;border-bottom:1px solid #030}table{border-collapse:collapse}")
	p("td,th{border:1px solid #030;padding:4px 8px;text-align:left}pre{background:#000;padding:10px}")
	p("a{color:#4f4;text-decoration:underline}</style></head><body>")
	p("<h1>TamaGo on EC2</h1>")
	p("<p>GOOS=%s GOARCH=%s %s | Image: %s | <a href=\"/debug/pprof/\">debug/pprof</a></p>",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), humanSize(binarySize))
	p("<p>Build: %s</p>", buildStamp)

	// Network
	p("<h2>Network</h2>")
	p("<table>")
	p("<tr><td>MAC</td><td>%s</td></tr>", mac)
	p("<tr><td>IP</td><td>%s/%d</td></tr>", lease.IP, lease.Prefix)
	p("<tr><td>Gateway</td><td>%s</td></tr>", lease.Gateway)
	p("<tr><td>DNS</td><td>%s</td></tr>", lease.DNS)
	p("<tr><td>DHCP Server</td><td>%s</td></tr>", lease.Server)
	sts := dev.Read32(ena.RegDevSts)
	p("<tr><td>ENA DEV_STS</td><td>0x%x</td></tr>", sts)
	p("<tr><td>ISR Hits</td><td>%d</td></tr>", isrHitsCount())
	p("</table>")

	// CPU
	p("<h2>CPU Registers</h2>")
	cr0 := readCR0()
	cr3 := readCR3()
	cr4 := readCR4()
	rflags := readRFLAGS()
	p("<table>")
	p("<tr><td>CR0</td><td>0x%x</td><td>PE=%v WP=%v PG=%v</td></tr>",
		cr0, cr0&1 != 0, cr0&(1<<16) != 0, cr0&(1<<31) != 0)
	p("<tr><td>CR3</td><td>0x%x</td><td>Page table base</td></tr>", cr3)
	p("<tr><td>CR4</td><td>0x%x</td><td>PAE=%v SMEP=%v SMAP=%v</td></tr>",
		cr4, cr4&(1<<5) != 0, cr4&(1<<20) != 0, cr4&(1<<21) != 0)
	p("<tr><td>RFLAGS</td><td>0x%x</td><td>IF=%v IOPL=%d</td></tr>",
		rflags, rflags&(1<<9) != 0, (rflags>>12)&3)
	p("</table>")

	// MSRs
	p("<h2>Key MSRs</h2>")
	p("<table>")
	p("<tr><th>MSR</th><th>Name</th><th>Value</th></tr>")
	msrs := [][2]interface{}{
		{uint32(0x1b), "IA32_APIC_BASE"},
		{uint32(0xc0000080), "IA32_EFER"},
		{uint32(0x2ff), "IA32_MTRR_DEF_TYPE"},
		{uint32(0x277), "IA32_PAT"},
		{uint32(0x10), "IA32_TSC"},
		{uint32(0x34), "MSR_SMI_COUNT"},
	}
	for _, m := range msrs {
		msr := m[0].(uint32)
		name := m[1].(string)
		val := readMSR(msr)
		p("<tr><td>0x%x</td><td>%s</td><td>0x%x</td></tr>", msr, name, val)
	}
	p("</table>")

	// CPUID
	p("<h2>CPUID</h2>")
	p("<table>")
	p("<tr><th>Leaf</th><th>EAX</th><th>EBX</th><th>ECX</th><th>EDX</th></tr>")
	for _, leaf := range []uint32{0, 1, 7, 0x80000000, 0x80000001} {
		a, b, c, d := cpuidLeaf(leaf)
		p("<tr><td>0x%x</td><td>0x%08x</td><td>0x%08x</td><td>0x%08x</td><td>0x%08x</td></tr>",
			leaf, a, b, c, d)
	}
	p("</table>")

	// MTRRs
	p("<h2>Variable-Range MTRRs</h2>")
	p("<table>")
	p("<tr><th>#</th><th>Base</th><th>Type</th><th>Mask</th><th>Valid</th></tr>")
	for i := 0; i < 8; i++ {
		base := readMSR(uint32(0x200 + 2*i))
		mask := readMSR(uint32(0x201 + 2*i))
		valid := mask&(1<<11) != 0
		typeName := [...]string{"UC", "WC", "??", "??", "WT", "WP", "WB"}
		t := base & 0xFF
		tn := "??"
		if int(t) < len(typeName) {
			tn = typeName[t]
		}
		p("<tr><td>%d</td><td>0x%x</td><td>%d (%s)</td><td>0x%x</td><td>%v</td></tr>",
			i, base&^0xFF, t, tn, mask&^0xFFF, valid)
	}
	p("</table>")

	// PCI devices
	p("<h2>PCI Bus 0 Devices</h2>")
	p("<table>")
	p("<tr><th>Slot</th><th>Vendor</th><th>Device</th><th>Class</th><th>BAR0</th><th>BAR2</th></tr>")
	p("%s", pciRows)
	p("</table>")

	// UEFI Memory Map
	p("<h2>UEFI Memory Map at Handoff</h2>")
	typeNames := map[uint32]string{
		0: "Reserved", 1: "LoaderCode", 2: "LoaderData",
		3: "BootSvcCode", 4: "BootSvcData", 5: "RuntimeCode",
		6: "RuntimeData", 7: "Conventional", 8: "Unusable",
		9: "ACPIReclaim", 10: "ACPINvs", 11: "MMIO",
		12: "MMIOPortSpace", 13: "PalCode", 14: "Persistent",
	}
	p("<table>")
	p("<tr><th>Type</th><th>Physical Start</th><th>Pages</th><th>Size</th><th>Attributes</th></tr>")
	for _, d := range memMap.Descriptors {
		tn := typeNames[d.Type]
		if tn == "" {
			tn = fmt.Sprintf("type(%d)", d.Type)
		}
		p("<tr><td>%s</td><td>0x%x</td><td>%d</td><td>%s</td><td>0x%x</td></tr>",
			tn, d.PhysicalStart, d.NumberOfPages, humanSize(int(d.Size())), d.Attribute)
	}
	p("</table>")

	// LAPIC
	p("<h2>LAPIC</h2>")
	lapic := x64.AMD64.LAPIC
	p("<table>")
	p("<tr><td>ID</td><td>0x%x</td></tr>", lapic.ID())
	p("<tr><td>Version</td><td>0x%x</td></tr>", lapic.Version())
	p("</table>")

	// Go Runtime
	p("<h2>Go Runtime</h2>")
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	p("<table>")
	p("<tr><td>HeapAlloc</td><td>%s</td></tr>", humanSize(int(ms.HeapAlloc)))
	p("<tr><td>HeapSys</td><td>%s</td></tr>", humanSize(int(ms.HeapSys)))
	p("<tr><td>HeapObjects</td><td>%d</td></tr>", ms.HeapObjects)
	p("<tr><td>NumGC</td><td>%d</td></tr>", ms.NumGC)
	p("<tr><td>NumGoroutine</td><td>%d</td></tr>", runtime.NumGoroutine())
	p("<tr><td>GOMAXPROCS</td><td>%d</td></tr>", runtime.GOMAXPROCS(0))
	p("</table>")

	p(`<hr><p><em>Served from bare-metal Go (<a href="https://github.com/usbarmory/tamago">TamaGo</a>) on AWS EC2 via UEFI. No Linux kernel.</em></p>`)
	p("</body></html>")
}

func humanSize(b int) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%d GiB", b>>30)
	case b >= 1<<20:
		return fmt.Sprintf("%d MiB", b>>20)
	case b >= 1<<10:
		return fmt.Sprintf("%d KiB", b>>10)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
