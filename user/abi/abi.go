// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

// Package abi holds what the kernel and a service at ring 3 must agree on:
// where the service's memory lies, the numbers of the system calls and the
// layout of the page of information the kernel keeps for the service.
//
// A system call is made with the SYSCALL instruction: the number in RAX,
// up to five arguments in RDI, RSI, RDX, R10 and R8, the result in RAX.
// Results from -4095 to -1 are errors (the negated Err* values). The kernel
// preserves every other general register except RCX and R11, which the
// instruction itself overwrites. It does not preserve the x87 and SSE
// registers apart from their control words.
//
// Sockets are TCP only and never block. A call that cannot proceed returns
// ErrAgain and the kernel then reports, once, when trying again is
// worthwhile: it appends an entry to the event ring. A thread with nothing
// to do waits with SysWait, which returns when the ring has entries the
// thread has not seen.
package abi

const (
	// Base is the lowest address of the service's memory. The kernel maps
	// the memory it has set aside for the service there, and the
	// service's runtime takes all of it as its own: image, heap and
	// stacks. It lies above everything the kernel maps at its own
	// addresses and within the 40 bits the runtime's heap can address.
	Base = 0x80_0000_0000

	// InfoAddr is the address of the page described by the Info*
	// offsets. The service can only read it.
	InfoAddr = Base + 0x1000

	// TextAddr is the address the service must be linked at (-T). The
	// image's first segment starts one page below, with the file's
	// headers.
	TextAddr = Base + 0x10000

	// EventAddr is the address of the event ring: EventSlots entries of
	// four bytes each, which the service can only read. An entry is a
	// socket's handle shifted left by EventShift, or'ed with Event* bits.
	// The kernel writes entry number n at index n modulo EventSlots and
	// then stores n+1 in the information page (InfoEventHead). The
	// service keeps track of how far it has read. A service that lets
	// the kernel get EventSlots entries ahead has lost events and must
	// try every socket it waits for.
	EventAddr  = Base + 0x2000
	EventSlots = 4096
	EventShift = 8

	// InfoMagic identifies the information page and the version of this
	// interface.
	InfoMagic = 0x3276732d32636574 // "tec2-sv2"
)

// Event bits.
const (
	// EventRead: receiving, or accepting on a listening socket, is worth
	// trying again. Also set when the connection has ended or failed.
	EventRead = 1 << iota
	// EventWrite: sending is worth trying again, or a connection
	// started with SysDial is established or has failed.
	EventWrite
)

// Offsets in the information page. All fields are 8 bytes.
const (
	InfoMagicOff = 0x00
	// Start and size of the service's memory.
	InfoRAMStart = 0x08
	InfoRAMSize  = 0x10
	// Number of threads the service may run, which is the number of
	// CPUs.
	InfoThreads = 0x18
	// Time: nanoseconds = int64(float64(time-stamp counter) * multiplier)
	// + offset, the kernel's own clock. The multiplier is a float64. The
	// kernel may change the offset at any time; each field is read and
	// written in one piece.
	InfoTimeMult   = 0x20
	InfoTimeOffset = 0x28
	// Number of entries the kernel has written to the event ring since
	// the service started. It wraps around at 32 bits.
	InfoEventHead = 0x30
)

// System calls.
const (
	// SysWrite(buf, n) appends n bytes to the service's output, which
	// the kernel logs.
	SysWrite = 1
	// SysExit(code) ends the service.
	SysExit = 2
	// SysThreadCreate(entry, a, b, c) starts a thread at entry with a,
	// b and c in RDI, RSI and RDX, every other register zero and no
	// stack.
	SysThreadCreate = 3
	// SysThreadExit() ends the calling thread.
	SysThreadExit = 4
	// SysWait(ns, seen) blocks the calling thread for at most ns
	// nanoseconds, or until SysWake, or until the event ring holds
	// entries beyond the first seen ones (compare InfoEventHead). A wake
	// that arrives before the wait is not lost. While another thread of
	// the service is running, the kernel cuts the wait short (after
	// WaitShareNS), so that the thread can take over work the other one
	// has queued.
	SysWait = 5
	// SysWake() ends the wait of every thread of the service.
	SysWake = 6
	// SysRandom(buf, n) fills n bytes with random data.
	SysRandom = 7
	// SysThreadPointer(SetFS, addr) sets the calling thread's FS base.
	// The number and the first argument are the ones the Go runtime
	// uses on its own when it does not run at ring 0.
	SysThreadPointer = 158
	SetFS            = 0x1002

	// SysListen(port) opens a socket that listens on the TCP port, on
	// every address of the machine, and returns its handle. The kernel
	// decides which ports a service may use.
	SysListen = 16
	// SysAccept(handle, addrs) takes one established connection from a
	// listening socket and returns its handle. If addrs is not zero the
	// kernel writes the connection's addresses there (see SockAddrs).
	SysAccept = 17
	// SysDial(ip, port) starts a connection to the IPv4 address (four
	// bytes, the first in the lowest byte) and port and returns its
	// handle at once. EventWrite reports the outcome; SysSockError
	// tells it. The kernel decides where a service may connect to, and
	// never allows the machine itself or a link-local address, where
	// the instance metadata service hands out the machine's
	// credentials.
	SysDial = 18
	// SysRecv(handle, buf, n) receives at most n bytes and returns how
	// many. Zero means the peer has finished sending.
	SysRecv = 19
	// SysSend(handle, buf, n) queues at most n bytes for sending and
	// returns how many it took.
	SysSend = 20
	// SysShutdown(handle, how) ends one or both directions of a
	// connection: Shut* bits.
	SysShutdown = 21
	// SysClose(handle) closes a socket. The handle may be given out
	// again at once.
	SysClose = 22
	// SysSockAddrs(handle, addrs) writes the socket's addresses to
	// addrs (see SockAddrs).
	SysSockAddrs = 23
	// SysSockError(handle) returns and clears the socket's pending
	// error, zero if there is none, or ErrAgain while a connection
	// started with SysDial is still being established.
	SysSockError = 24
	// SysDialName(name, n, port) is SysDial for a host name of n bytes:
	// the kernel resolves the name and connects to the first IPv4
	// address. The handle is returned at once and the socket counts as
	// being established until that is done; ErrNoName from SysSockError
	// means the name does not exist. A service has no other way to
	// resolve names. The kernel decides by name where a service may
	// connect to; an address written as text is refused, SysDial is for
	// those. A name never leads to the machine itself or to a link-local
	// address (ErrAccess). ErrAgain from the call itself means that too
	// many names are being resolved at the moment.
	SysDialName = 25
	// SysSockPeer(handle, buf, n) tells who the peer of a connection is
	// that the kernel protects with TLS: the kernel has completed the
	// handshake and accepted the peer before the service sees the
	// connection. It writes to buf, if all of it fits in n bytes:
	// the length of the peer's service name (2 bytes, little-endian),
	// the length of the application protocol that was agreed on (2
	// bytes), the length of the peer's certificate (4 bytes), then the
	// name, the protocol and the certificate (DER). It returns the
	// number of bytes all of it takes, also when n is too small.
	// ErrNotConn means the connection is not one the kernel protects,
	// or is not established.
	SysSockPeer = 26
	// SysToken(buf, n, m) makes a token with which the service tells
	// another service who it is. The first n bytes of buf name the
	// receiver; buf has room for m bytes. The kernel holds the key and
	// writes the whole token; the receiver's name is all the service
	// decides. The kernel writes to buf, if all of it fits in m bytes:
	// the time the token ends (8 bytes, little-endian, seconds since
	// 1970), then the token. It returns the number of bytes all of it
	// takes, also when m is too small. ErrAccess means the kernel makes
	// no tokens for this service or none for this receiver.
	SysToken = 27
)

// SockAddrs is the size of the addresses of a socket as SysAccept and
// SysSockAddrs write them: local IPv4 address (4 bytes), local port (2
// bytes, little-endian), 2 bytes of padding, then the same for the remote
// side.
const SockAddrs = 16

// SysShutdown bits.
const (
	ShutRead  = 1
	ShutWrite = 2
)

// Errors. The numbers are those of Linux, so that the service can turn
// them into the errors Go programs test for.
const (
	ErrBadHandle   = 9  // not a handle of an open socket
	ErrAgain       = 11 // no more threads; a socket call would block
	ErrAccess      = 13 // the kernel does not allow this port or address
	ErrFault       = 14 // a buffer outside the service's memory
	ErrInvalid     = 22
	ErrTooMany     = 24 // no more sockets
	ErrPipe        = 32 // sending after the connection was shut down
	ErrNoSys       = 38 // no such system call
	ErrAddrInUse   = 98
	ErrNetDown     = 100 // the kernel has no network for the service
	ErrNetUnreach  = 101
	ErrConnAborted = 103
	ErrConnReset   = 104
	ErrNotConn     = 107
	ErrTimedOut    = 110
	ErrConnRefused = 111
	ErrHostUnreach = 113
	ErrInProgress  = 115
	ErrIO          = 5 // any other failure of the network
	ErrNoName      = 2 // SysDialName: the name does not exist
)

// Limits on single calls.
const (
	MaxWrite  = 64 << 10
	MaxRandom = 4 << 10
	// MaxWaitNS is the longest one SysWait blocks.
	MaxWaitNS = 10_000_000_000
	// WaitShareNS is the longest SysWait blocks while another thread of
	// the service is running.
	WaitShareNS = 1_000_000
	// MaxIO is the most one SysRecv or SysSend moves.
	MaxIO = 1 << 20
	// MaxName is the longest host name SysDialName takes.
	MaxName = 253
	// MaxPeer is the most SysSockPeer writes.
	MaxPeer = 64 << 10
	// MaxAudience is the longest receiver's name SysToken takes, and
	// MaxToken the most it writes.
	MaxAudience = 255
	MaxToken    = 16 << 10
)
