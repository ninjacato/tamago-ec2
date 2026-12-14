// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package socket

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"

	"github.com/ninjacato/tamago-ec2/user/abi"
)

// Peer is who the kernel found at the other end of a connection that it
// protects with TLS. The kernel completed the handshake and accepted the
// peer before the service saw the connection.
type Peer struct {
	// Service is the name the kernel's registry of keys has for the
	// peer's key.
	Service string
	// Protocol is the application protocol the two sides agreed on
	// (ALPN), such as "h2", or empty.
	Protocol string
	// Certificate is the peer's certificate (DER). Only its public key
	// means anything.
	Certificate []byte
}

// ErrNoPeer is returned for a connection that the kernel does not protect
// with TLS.
var ErrNoPeer = errors.New("socket: not a connection the kernel protects with TLS")

// PeerOf returns the peer of a connection of this package.
func PeerOf(c net.Conn) (Peer, error) {
	if f, ok := c.(*fd); ok {
		return f.Peer()
	}
	// A connection made through Go's net package (net.Listen, net.Dial)
	// is wrapped in a type of that package, which does not give the
	// wrapped connection back. Its two addresses do identify it: no two
	// open connections share them.
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return Peer{}, ErrNoPeer
	}
	remote, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return Peer{}, ErrNoPeer
	}
	for i := range fds[:topHandle.Load()+1] {
		f := fds[i].Load()
		if f == nil {
			continue
		}
		f.mu.Lock()
		fl, fr := f.local, f.remote
		f.mu.Unlock()
		if fl != nil && fr != nil && fl.Port == local.Port && fr.Port == remote.Port &&
			fl.IP.Equal(local.IP) && fr.IP.Equal(remote.IP) {
			return f.Peer()
		}
	}
	return Peer{}, ErrNoPeer
}

// Peer returns the peer of the connection.
func (f *fd) Peer() (Peer, error) {
	if err := f.use(); err != nil {
		return Peer{}, err
	}
	defer f.done()
	buf := make([]byte, 8<<10)
	for {
		n, e := call(abi.SysSockPeer, uintptr(f.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		switch {
		case e == syscall.ENOTCONN:
			return Peer{}, ErrNoPeer
		case e != 0:
			return Peer{}, e
		case n > abi.MaxPeer || n < 8:
			return Peer{}, syscall.EIO
		case n > len(buf):
			buf = make([]byte, n)
			continue
		}
		name := int(binary.LittleEndian.Uint16(buf))
		proto := int(binary.LittleEndian.Uint16(buf[2:]))
		cert := int(binary.LittleEndian.Uint32(buf[4:]))
		if 8+name+proto+cert != n {
			return Peer{}, syscall.EIO
		}
		b := buf[8:n]
		return Peer{
			Service:     string(b[:name]),
			Protocol:    string(b[name : name+proto]),
			Certificate: b[name+proto:],
		}, nil
	}
}
