// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package kerneltls is for libraries that expect a TLS connection where
// the kernel has done the TLS (package user/socket, proc/tlsnet in the
// kernel). Such a library looks at a tls.ConnectionState to learn who the
// peer is; this package makes one from what the kernel reports.
//
// The service holds no key and has verified nothing itself. The state is
// the kernel's statement that the handshake completed, with TLS 1.3, and
// that the peer holds the private key of the certificate.
package kerneltls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"

	"github.com/ninjacato/tamago-ec2/user/socket"
)

// State returns the connection state of a connection that the kernel
// protects with TLS, and the peer as the kernel names it. It fails for any
// other connection, so that code which relies on the peer's identity
// cannot mistake a plain connection for a protected one.
func State(c net.Conn) (tls.ConnectionState, socket.Peer, error) {
	p, err := socket.PeerOf(c)
	if err != nil {
		return tls.ConnectionState{}, socket.Peer{}, err
	}
	cert, err := x509.ParseCertificate(p.Certificate)
	if err != nil {
		return tls.ConnectionState{}, socket.Peer{}, fmt.Errorf("kerneltls: the peer's certificate: %w", err)
	}
	return tls.ConnectionState{
		Version:            tls.VersionTLS13,
		HandshakeComplete:  true,
		NegotiatedProtocol: p.Protocol,
		PeerCertificates:   []*x509.Certificate{cert},
	}, p, nil
}

type contextKey struct{}

// Conn is what ConnContext stores for a connection.
type Conn struct {
	State tls.ConnectionState
	Peer  socket.Peer
}

// ConnContext is for http.Server.ConnContext: it stores the connection's
// state and peer for the handlers, which get them with FromContext. For a
// connection that the kernel does not protect it stores nothing.
//
// The server speaks HTTP on the plain bytes. For HTTP/2, which the kernel
// can have agreed on with the peer, allow it without TLS in the server's
// Protocols (SetUnencryptedHTTP2).
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	state, peer, err := State(c)
	if err != nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, &Conn{State: state, Peer: peer})
}

// FromContext returns what ConnContext stored for the request's
// connection.
func FromContext(ctx context.Context) (*Conn, bool) {
	c, ok := ctx.Value(contextKey{}).(*Conn)
	return c, ok
}
