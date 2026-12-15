// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

// Package login holds the protocols with which the kernel logs a service
// at ring 3 in to what it connects to: PostgreSQL, Redis and Kafka, and the
// signing of requests to AWS. The password, the token or the access key
// stays in the kernel. The service asks for a connection by host name and
// gets one on which the log-in has happened (package proc/tlsnet runs these
// protocols on the connections it protects with TLS).
//
// Each protocol is a small client for the start of a conversation. It reads
// what a server sends only until the log-in is over; for PostgreSQL it also
// reads the service's first message, and for AWS every request the service
// sends. Everything it reads has a size limit.
//
// The package uses the standard library only and runs on any system, so
// its tests run against real servers on the machine that builds the kernel.
package login

import (
	"errors"
	"io"
)

// Protocol is a log-in that the kernel performs on a connection.
type Protocol interface {
	// Before runs on the connection before TLS is started, for a
	// protocol that negotiates TLS itself. Most do nothing.
	Before(rw io.ReadWriter) error
	// Login runs on the connection once TLS is up. Its reads and writes
	// block. host is the name the service asked for. It returns the Filter for the rest of the connection, or
	// nil when the service can have the connection as it is.
	Login(rw io.ReadWriter, host string) (Filter, error)
}

// Filter sees what the service sends on a connection after the log-in.
type Filter interface {
	// Outbound takes bytes the service wrote. It returns the bytes to
	// send to the server in their place and bytes to hand to the
	// service as if the server had sent them. Both are valid until the
	// next call. An error ends the connection. The filter keeps what it
	// cannot pass on yet, within its own limit.
	Outbound(p []byte) (forward, reply []byte, err error)
	// Hold reports whether what the server sends is kept back from the
	// service for now.
	Hold() bool
	// Done reports that the filter has nothing more to do: the rest of
	// the connection passes unchanged.
	Done() bool
}

// Secret returns a password or a token when a log-in needs it. A function
// lets the value change while the kernel runs, and lets one be made for
// each connection.
type Secret func() (string, error)

// Static is the Secret for a value that does not change.
func Static(value string) Secret {
	return func() (string, error) { return value, nil }
}

// Errors.
var (
	// ErrRefused: the server refused the log-in.
	ErrRefused = errors.New("login: the server refused the log-in")
	// ErrProtocol: the server or the service sent what the protocol does
	// not allow at that point, or more than the limit.
	ErrProtocol = errors.New("login: unexpected message")
	// ErrDenied: the service sent a request the configuration does not
	// allow.
	ErrDenied = errors.New("login: the request is not allowed")
)

// readFull reads exactly len(p) bytes, one Read at a time, so that nothing
// beyond them is taken from the connection.
func readFull(r io.Reader, p []byte) error {
	_, err := io.ReadFull(r, p)
	return err
}

func writeAll(w io.Writer, p []byte) error {
	_, err := w.Write(p)
	return err
}
