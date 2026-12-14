// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package proc

import (
	"net/netip"

	"github.com/ninjacato/tamago-ec2/user/abi"
)

// Errno is an error of a socket operation as the service sees it: one of
// the abi.Err* numbers.
type Errno uint64

func (e Errno) Error() string {
	switch e {
	case abi.ErrAgain:
		return "operation would block"
	case abi.ErrAccess:
		return "not allowed for this service"
	case abi.ErrAddrInUse:
		return "address in use"
	case abi.ErrConnRefused:
		return "connection refused"
	case abi.ErrConnReset:
		return "connection reset"
	case abi.ErrTimedOut:
		return "timed out"
	}
	return "network error " + itoa(uint64(e))
}

func itoa(v uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + v%10)
		if v /= 10; v == 0 {
			return string(b[i:])
		}
	}
}

// ErrWouldBlock is what a Socket returns when an operation cannot proceed
// now.
const ErrWouldBlock = Errno(abi.ErrAgain)

// Events are the abi.Event* bits.
type Events uint32

// Network makes the sockets of a service. The kernel's network stack
// implements it (package proc/netstack).
type Network interface {
	// Listen opens a socket that accepts connections to the port.
	Listen(port uint16) (Socket, error)
	// Dial starts a connection and returns without waiting for it.
	Dial(to netip.AddrPort) (Socket, error)
}

// NameDialer is a Network that wants to know the host name a connection is
// made for, because it treats destinations differently (package
// proc/tlsnet). to is the address the kernel resolved the name to.
type NameDialer interface {
	DialName(host string, to netip.AddrPort) (Socket, error)
}

// PeerSocket is a Socket of a connection on which the kernel has
// established who the peer is. ok is false while that is not so.
type PeerSocket interface {
	Peer() (service, protocol string, certificate []byte, ok bool)
}

// Socket is a TCP socket that never blocks. Its errors are Errno values.
// Read, Write and Accept return ErrWouldBlock when they cannot proceed; the
// caller then finds out when to try again with Notify and Ready.
type Socket interface {
	// Notify sets the function the network calls when the socket may
	// have become ready for what the bits say. The network calls it from
	// its own goroutines with its locks held, so the function must be
	// short and must not call the socket. Set it once, before the socket
	// is used.
	Notify(func(Events))
	// Ready reports what the socket is ready for now.
	Ready() Events
	// Accept takes one established connection from a listening socket.
	Accept() (Socket, error)
	// Read receives into p. It returns 0 and no error when the peer has
	// finished sending.
	Read(p []byte) (int, error)
	// Write queues bytes of p for sending and returns how many.
	Write(p []byte) (int, error)
	// Shutdown ends one or both directions of a connection.
	Shutdown(read, write bool) error
	// Err returns and clears the socket's pending error, such as the
	// failure of a connection attempt, and ErrWouldBlock while an
	// attempt is still under way.
	Err() error
	// Addrs returns the socket's own address and its peer's.
	Addrs() (local, remote netip.AddrPort)
	// Close releases the socket. No Notify call is made after it
	// returns.
	Close()
}
