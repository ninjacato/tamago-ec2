// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/ninjacato/tamago-ec2/proc"
	"github.com/ninjacato/tamago-ec2/proc/login"
	"github.com/ninjacato/tamago-ec2/proc/netstack"
	"github.com/ninjacato/tamago-ec2/proc/tlsnet"
	"github.com/ninjacato/tamago-ec2/proc/token"
	"github.com/ninjacato/tamago-ec2/ring3"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

// ServiceMemory is the amount of physical memory, in bytes, to set aside
// for a service at ring 3 (see StartService). It must be set before Run,
// because the memory is taken from the firmware, and is rounded up to a
// multiple of 2 MiB. Zero sets nothing aside.
var ServiceMemory uint64

var serviceMemory proc.Memory

// reserveService takes ServiceMemory bytes from the firmware's free memory.
// The firmware's allocation call cannot say where it put a block, so the
// place is chosen here from the firmware's memory map: above 4 GiB if
// possible, to leave the memory below for what needs it.
func reserveService() {
	const align = 2 << 20
	size := (ServiceMemory + align - 1) &^ (align - 1)
	if size == 0 {
		return
	}
	m, err := x64.UEFI.Boot.GetMemoryMap()
	if err != nil {
		fatal("service memory: reading the firmware's memory map: %v", err)
	}
	ramStart, ramEnd := runtime.MemRegion()
	// Above 4 GiB the lowest block that fits; failing that, the highest
	// below.
	var high, low uint64
	for _, d := range m.Descriptors {
		if d.Type != uefi.EfiConventionalMemory {
			continue
		}
		start := (max(d.PhysicalStart, align) + align - 1) &^ (align - 1)
		if start+size < start || start+size > d.PhysicalEnd() {
			continue
		}
		if start < ramEnd && ramStart < start+size {
			continue // the kernel's own memory
		}
		if start >= 4<<30 {
			if high == 0 || start < high {
				high = start
			}
		} else if start > low {
			low = start
		}
	}
	addr := high
	if addr == 0 {
		addr = low
	}
	if addr == 0 {
		fatal("service memory: no free block of %d MiB", size>>20)
	}
	if err := x64.UEFI.Boot.AllocatePages(uefi.AllocateAddress, uefi.EfiLoaderData, int(size), addr); err != nil {
		fatal("service memory: allocating %d MiB at %#x: %v", size>>20, addr, err)
	}
	serviceMemory = proc.Memory{Addr: uintptr(addr), Size: size}
	log.Printf("service memory: %d MiB at %#x", size>>20, addr)
}

// ServiceOptions is what the application decides about a service.
type ServiceOptions struct {
	// Output receives what the service prints.
	Output func(text []byte)
	// Listen lists the TCP ports the service may listen on.
	Listen []uint16
	// Dial reports whether the service may connect to an address. Nil
	// means nowhere.
	Dial func(to netip.AddrPort) bool
	// DialName reports whether the service may connect to a host by
	// name. The kernel resolves the name and connects to the address it
	// gets, without asking Dial. Nil means no names.
	DialName func(host string, port uint16) bool
	// Resolve replaces the kernel's resolver for the service's names.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Sockets is the most sockets the service may have open at a time.
	// Zero means 1024.
	Sockets int
	// TLS makes the kernel speak TLS for the service on the ports and
	// to the destinations it names (package proc/tlsnet). The ports
	// must also be in Listen and the destinations allowed by DialName.
	TLS *tlsnet.Config
	// Token makes the kernel issue tokens with which the service
	// identifies itself to the receivers it lists (package proc/token).
	// With TLS and Token a service needs no key of its own.
	Token *token.Config
	// Profile and NoYield are proc.Config's.
	Profile bool
	NoYield bool
}

// serviceNetwork makes the sockets of services from the kernel's network
// stack. It is set when the stack is up.
var serviceNetwork proc.Network

// StartService loads the ELF image of a program built with package user
// into the memory set aside with ServiceMemory and runs it at ring 3. Only
// one service can run at a time: the memory is cleared and reused.
func StartService(image []byte, opt ServiceOptions) (*proc.Process, error) {
	if serviceMemory.Size == 0 {
		return nil, errors.New("no memory was set aside for a service: set ServiceMemory before Run")
	}
	// Without the time slice and the kick a thread that never makes a
	// system call would keep its CPU, and the kernel could not stop its
	// own world.
	if ring3.SliceTSC() == 0 {
		return nil, errors.New("this CPU's timer could not be measured, so stays at ring 3 cannot be bounded")
	}
	if !ring3.KernelMaps(uint64(serviceMemory.Addr), serviceMemory.Size) {
		return nil, fmt.Errorf("the kernel's page tables do not map the service's memory at %#x", serviceMemory.Addr)
	}
	resolve := opt.Resolve
	if resolve == nil {
		resolve = resolveName
	}
	network := serviceNetwork
	if opt.TLS != nil {
		if network == nil {
			return nil, errors.New("TLS for a service needs the network")
		}
		for port := range opt.TLS.Listen {
			if !slices.Contains(opt.Listen, port) {
				return nil, fmt.Errorf("TLS port %d is not among the ports the service may listen on", port)
			}
		}
		n, err := tlsnet.New(network, *opt.TLS)
		if err != nil {
			return nil, err
		}
		network = n
	}
	var tokens func(string) (string, time.Time, error)
	if opt.Token != nil {
		issuer, err := token.New(*opt.Token)
		if err != nil {
			return nil, err
		}
		tokens = func(audience string) (string, time.Time, error) {
			t, expiry, err := issuer.Token(audience)
			if err == token.ErrAudience {
				err = proc.Errno(abi.ErrAccess)
			}
			return t, expiry, err
		}
	}
	return proc.Start(image, serviceMemory, proc.Config{
		Threads: runtime.GOMAXPROCS(0),
		Clock: func() (float64, int64) {
			return x64.AMD64.TimerMultiplier, x64.AMD64.TimerOffset
		},
		Output: opt.Output,
		// A CPU that runs threads all the time never reaches the
		// idle hook, which otherwise passes device interrupts on to
		// the receive loop.
		AfterInterrupt: func() { deliverIOWake() },
		WakeCPUs: func() {
			atomic.AddUint32(&wakeSeq, 1)
			wakeHaltedCPUs()
		},
		Network:  network,
		Listen:   opt.Listen,
		Dial:     opt.Dial,
		DialName: opt.DialName,
		Resolve:  resolve,
		Sockets:  opt.Sockets,
		Token:    tokens,
		Profile:  opt.Profile,
		NoYield:  opt.NoYield,
	})
}

// SetServiceStack makes s the network stack that services get their
// sockets from. The bootstrap calls it with its own stack; a kernel that
// builds a stack itself, as the tests do, calls it before StartService.
func SetServiceStack(s *stack.Stack) {
	serviceNetwork = &netstack.Network{Stack: s}
}

// resolveName resolves a host name for a service with the kernel's own
// resolver, the one the DHCP lease configured.
func resolveName(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err == nil {
		return addrs, nil
	}
	var de *net.DNSError
	switch {
	case errors.As(err, &de) && de.IsNotFound:
		return nil, proc.Errno(abi.ErrNoName)
	case errors.As(err, &de) && de.IsTimeout:
		return nil, proc.Errno(abi.ErrTimedOut)
	}
	// The name may well exist: the resolver could not tell.
	return nil, proc.Errno(abi.ErrHostUnreach)
}

// TakeEnv returns an environment variable of the kernel and removes it. It
// is for a secret that arrived with the configuration (see package
// internal/ssmenv), such as the service's private key: the caller hands it
// to the part of the kernel that needs it, and nothing that lists the
// environment later shows it. A service at ring 3 has no environment.
func TakeEnv(name string) (string, bool) {
	value, ok := os.LookupEnv(name)
	if ok {
		os.Unsetenv(name)
	}
	return value, ok
}

// Set when the network is up and the instance's region is known.
var (
	instanceRegion   string
	instanceMetadata *imds.Client
)

// Region returns the AWS region the instance runs in, once the bootstrap
// has asked for it: by the time the application starts.
func Region() string { return instanceRegion }

// InstanceCredentials returns the credentials of the instance's role, for
// the log-ins and the request signing that the kernel does for a service
// (package proc/login). They come from the instance metadata service, which
// only the kernel can reach, and are fetched again shortly before they
// expire.
func InstanceCredentials() login.CredentialsFunc {
	var cache *aws.CredentialsCache
	var once sync.Once
	return func() (login.Credentials, error) {
		if instanceMetadata == nil {
			return login.Credentials{}, errors.New("the instance's credentials are not available before the network is up")
		}
		once.Do(func() {
			role := ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = instanceMetadata })
			cache = aws.NewCredentialsCache(role)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := cache.Retrieve(ctx)
		if err != nil {
			return login.Credentials{}, err
		}
		return login.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}, nil
	}
}

// ConfigurationService returns the name under which the bootstrap read the
// configuration from SSM Parameter Store (/application/<name>/...), or the
// empty string if the image was built without one.
func ConfigurationService() string { return ssmService }
