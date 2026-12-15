// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package tlsnet gives a service at ring 3 connections that the kernel
// protects with TLS. It wraps the kernel's network (a proc.Network): on the
// ports and for the destinations its configuration names, the kernel runs
// the TLS handshake, decides whether the peer is acceptable, and hands the
// service a socket that carries the plain bytes. The service never holds
// the private key or a session key, cannot skip the check of the peer and
// cannot choose who it trusts.
//
// Peers are identified by their public keys. There is no certificate
// authority: each side presents a self-signed certificate that only carries
// its key, the handshake proves that the peer holds the private key, and a
// registry of public keys says which service a key belongs to. A listening
// port names the services that may connect; a destination names the one
// service that must answer.
//
// Only TLS 1.3 is spoken, and the only key exchange is X25519MLKEM768, the
// hybrid of X25519 and ML-KEM-768.
//
// The configuration is a Go value that the program which builds the kernel
// hands to the kernel, so it is part of the kernel image.
package tlsnet

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/ninjacato/tamago-ec2/proc"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

// Registry says which service a public key belongs to. A service can have
// several keys, so that it can change its key without a moment at which
// its peers know neither the old nor the new one.
type Registry struct {
	entries []entry
}

type entry struct {
	service string
	key     interface{ Equal(crypto.PublicKey) bool }
}

// Add makes key a key of the service.
func (r *Registry) Add(service string, key crypto.PublicKey) error {
	k, ok := key.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return fmt.Errorf("tlsnet: a %T cannot be compared with a peer's key", key)
	}
	if service == "" || len(service) > 255 {
		return errors.New("tlsnet: a service name has 1 to 255 bytes")
	}
	if other, ok := r.Service(key); ok {
		if other == service {
			return nil
		}
		return fmt.Errorf("tlsnet: %q and %q have the same key", other, service)
	}
	r.entries = append(r.entries, entry{service, k})
	return nil
}

// AddPEM is Add for a key in PEM ("PUBLIC KEY").
func (r *Registry) AddPEM(service string, keyPEM []byte) error {
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		return fmt.Errorf("tlsnet: the key of %q is not a PEM public key", service)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("tlsnet: the key of %q: %w", service, err)
	}
	return r.Add(service, key)
}

// ParsePrivateKey reads a private key in PEM: PKCS #8 ("PRIVATE KEY") or,
// for an ECDSA key, SEC 1 ("EC PRIVATE KEY").
func ParsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("tlsnet: the private key is not PEM")
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if key, ok := parsed.(crypto.Signer); ok {
			return key, nil
		}
		return nil, fmt.Errorf("tlsnet: a %T cannot sign", parsed)
	}
	return nil, fmt.Errorf("tlsnet: unexpected PEM type %q", block.Type)
}

// Service returns the service that key belongs to.
func (r *Registry) Service(key crypto.PublicKey) (string, bool) {
	if r == nil {
		return "", false
	}
	for _, e := range r.entries {
		if e.key.Equal(key) {
			return e.service, true
		}
	}
	return "", false
}

func (r *Registry) has(service string) bool {
	return r != nil && slices.ContainsFunc(r.entries, func(e entry) bool { return e.service == service })
}

// Listen describes a port on which the kernel accepts TLS connections for
// the service.
type Listen struct {
	// Callers names the services that may connect. A connection from any
	// other key is closed during the handshake and the service never
	// sees it.
	Callers []string
	// Protocols are the application protocols offered to the client
	// (ALPN), in order of preference, such as "h2". If the list is not
	// empty a client must name one of them.
	Protocols []string
}

// Dial describes a destination to which the kernel speaks TLS for the
// service. It applies to connections the service makes by host name.
type Dial struct {
	Host string
	Port uint16
	// Service is the service that must answer: the kernel closes the
	// connection if the server's key belongs to another one or to none.
	Service string
	// Protocols are the application protocols to offer (ALPN).
	Protocols []string
}

// Config says where the kernel speaks TLS and as whom.
type Config struct {
	// Key identifies the service to its peers. It stays in the kernel.
	Key crypto.Signer
	// Registry holds the keys of the peers.
	Registry *Registry
	// Listen has the TLS ports. A port that is not in it is passed on
	// to the network unchanged.
	Listen map[uint16]Listen
	// Dial has the TLS destinations. A destination that is not in it
	// is passed on unchanged, and so is every connection made by
	// address.
	Dial []Dial
	// HandshakeTimeout bounds a handshake, and with it how long a peer
	// that says nothing occupies the kernel. Zero means 10 seconds.
	HandshakeTimeout time.Duration
	// Log receives one line for each handshake that fails. It may be
	// nil.
	Log func(format string, args ...any)
}

// Limits.
const (
	// maxHandshakes is the number of inbound handshakes in progress on a
	// port beyond which new connections are closed at once.
	maxHandshakes = 256
	// acceptQueue is the number of connections that wait for the
	// service to accept them, per port. The handshakes of further ones
	// wait.
	acceptQueue = 128
	// sendLimit is the number of encrypted bytes that may wait for the
	// network before the service is told to wait.
	sendLimit = 256 << 10
	// maxPlain is the most plain bytes one Write takes.
	maxPlain = 64 << 10
	// lingerTime is how long a closed connection keeps trying to send
	// what the service had written.
	lingerTime = 5 * time.Second
)

// Network is a proc.Network that speaks TLS where its configuration says.
type Network struct {
	lower   proc.Network
	cfg     Config
	cert    tls.Certificate
	timeout time.Duration

	// Counters, for the application's diagnostics.
	Handshakes atomic.Uint64 // completed
	Failed     atomic.Uint64 // failed or refused
}

// New returns the network that speaks TLS on top of lower as cfg says.
func New(lower proc.Network, cfg Config) (*Network, error) {
	if lower == nil {
		return nil, errors.New("tlsnet: no network")
	}
	if cfg.Key == nil {
		return nil, errors.New("tlsnet: no key")
	}
	for port, l := range cfg.Listen {
		if len(l.Callers) == 0 {
			return nil, fmt.Errorf("tlsnet: port %d has no callers", port)
		}
		for _, c := range l.Callers {
			if !cfg.Registry.has(c) {
				return nil, fmt.Errorf("tlsnet: port %d: caller %q has no key in the registry", port, c)
			}
		}
	}
	for _, d := range cfg.Dial {
		if d.Host == "" || d.Port == 0 {
			return nil, errors.New("tlsnet: a destination without host or port")
		}
		if !cfg.Registry.has(d.Service) {
			return nil, fmt.Errorf("tlsnet: %s:%d: service %q has no key in the registry", d.Host, d.Port, d.Service)
		}
	}
	cert, err := selfSigned(cfg.Key)
	if err != nil {
		return nil, err
	}
	n := &Network{lower: lower, cfg: cfg, cert: cert, timeout: cfg.HandshakeTimeout}
	if n.timeout <= 0 {
		n.timeout = 10 * time.Second
	}
	return n, nil
}

// selfSigned wraps the key in a certificate. Nothing in the certificate but
// the key is ever looked at.
func selfSigned(key crypto.Signer) (tls.Certificate, error) {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsnet: certificate for the key: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

var errRefused = errors.New("tlsnet: the peer is not allowed here")

// tlsConfig returns the TLS settings for one side. accept decides about the
// service that the peer's key belongs to.
func (n *Network) tlsConfig(protocols []string, accept func(service string) bool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{n.cert},
		NextProtos:       protocols,
		// Small records at the start of a connection are for slow
		// links to browsers.
		DynamicRecordSizingDisabled: true,
		// A resumed session would be accepted on the strength of an
		// earlier check. Every connection is checked afresh.
		SessionTicketsDisabled: true,
		ClientAuth:             tls.RequireAnyClientCert,
		// The chain and name checks of crypto/tls have nothing to
		// work on: the registry decides, below.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("tlsnet: the peer sent no certificate")
			}
			service, ok := n.cfg.Registry.Service(cs.PeerCertificates[0].PublicKey)
			if !ok {
				return errors.New("tlsnet: the peer's key is not in the registry")
			}
			if !accept(service) {
				return fmt.Errorf("%w: %q", errRefused, service)
			}
			if len(protocols) > 0 && cs.NegotiatedProtocol == "" {
				return errors.New("tlsnet: the peer named no application protocol")
			}
			return nil
		},
	}
}

func (n *Network) logf(format string, args ...any) {
	if n.cfg.Log != nil {
		n.cfg.Log(format, args...)
	}
}

// Listen implements proc.Network.
func (n *Network) Listen(port uint16) (proc.Socket, error) {
	l, ok := n.cfg.Listen[port]
	if !ok {
		return n.lower.Listen(port)
	}
	s, err := n.lower.Listen(port)
	if err != nil {
		return nil, err
	}
	callers := slices.Clone(l.Callers)
	ln := &listener{
		n:      n,
		lower:  s,
		port:   port,
		cfg:    n.tlsConfig(l.Protocols, func(service string) bool { return slices.Contains(callers, service) }),
		sig:    make(chan struct{}, 1),
		done:   make(chan struct{}),
		queue:  make(chan *conn, acceptQueue),
		tokens: make(chan struct{}, maxHandshakes),
	}
	s.Notify(ln.lowerEvent)
	go ln.run()
	return ln, nil
}

// Dial implements proc.Network. A connection made by address is never one
// of the configured destinations.
func (n *Network) Dial(to netip.AddrPort) (proc.Socket, error) {
	return n.lower.Dial(to)
}

// DialName implements proc.NameDialer: to is the address that host was
// resolved to.
func (n *Network) DialName(host string, to netip.AddrPort) (proc.Socket, error) {
	i := slices.IndexFunc(n.cfg.Dial, func(d Dial) bool { return d.Host == host && d.Port == to.Port() })
	if i < 0 {
		return n.lower.Dial(to)
	}
	d := n.cfg.Dial[i]
	s, err := n.lower.Dial(to)
	if err != nil {
		return nil, err
	}
	c := newConn(n, s)
	cfg := n.tlsConfig(d.Protocols, func(service string) bool { return service == d.Service })
	c.tc = tls.Client(&c.raw, cfg)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), n.timeout)
		defer cancel()
		c.raw.deadline = time.Now().Add(n.timeout)
		// The connection first.
		for {
			err := s.Err()
			if err == nil {
				break
			}
			if err != proc.ErrWouldBlock {
				c.fail(err)
				return
			}
			if !c.raw.wait() {
				c.fail(proc.Errno(abi.ErrTimedOut))
				return
			}
		}
		if err := c.handshake(ctx); err != nil {
			n.Failed.Add(1)
			n.logf("tlsnet: handshake with %s:%d: %v", d.Host, d.Port, err)
			c.fail(handshakeErrno(err))
			return
		}
		n.Handshakes.Add(1)
		c.open()
	}()
	return c, nil
}

// handshakeErrno is what the service learns about a failed handshake: that
// the kernel refused the peer, that it took too long, or that it failed.
// The reason in detail goes to the kernel's log.
func handshakeErrno(err error) error {
	switch {
	case errors.Is(err, errTimeout), errors.Is(err, context.DeadlineExceeded):
		return proc.Errno(abi.ErrTimedOut)
	case errors.Is(err, errClosed):
		return proc.Errno(abi.ErrConnAborted)
	}
	var e proc.Errno
	if errors.As(err, &e) {
		return e
	}
	return proc.Errno(abi.ErrAccess)
}

// listener is a TLS port: it takes connections from the network, runs
// their handshakes, and queues those that passed for the service.
type listener struct {
	n     *Network
	lower proc.Socket
	port  uint16
	cfg   *tls.Config

	notify atomic.Pointer[func(proc.Events)]
	sig    chan struct{}
	done   chan struct{}
	closed atomic.Bool
	queue  chan *conn
	// tokens holds one entry per handshake in progress.
	tokens chan struct{}
}

func (l *listener) lowerEvent(proc.Events) {
	select {
	case l.sig <- struct{}{}:
	default:
	}
}

func (l *listener) run() {
	for {
		s, err := l.lower.Accept()
		if err == proc.ErrWouldBlock {
			select {
			case <-l.sig:
				continue
			case <-l.done:
				return
			}
		}
		if err != nil {
			select {
			case <-l.done:
				return
			case <-time.After(10 * time.Millisecond):
				continue
			}
		}
		select {
		case l.tokens <- struct{}{}:
		default:
			l.n.Failed.Add(1)
			s.Close()
			continue
		}
		c := newConn(l.n, s)
		c.tc = tls.Server(&c.raw, l.cfg)
		go l.serve(c)
	}
}

func (l *listener) serve(c *conn) {
	ctx, cancel := context.WithTimeout(context.Background(), l.n.timeout)
	c.raw.deadline = time.Now().Add(l.n.timeout)
	err := c.handshake(ctx)
	cancel()
	// The token is kept until the service has the connection, so that a
	// service which accepts none does not collect them without bound.
	defer func() { <-l.tokens }()
	if err != nil {
		l.n.Failed.Add(1)
		_, remote := c.lower.Addrs()
		l.n.logf("tlsnet: handshake on port %d with %v: %v", l.port, remote, err)
		c.Close()
		return
	}
	l.n.Handshakes.Add(1)
	c.open()
	select {
	case l.queue <- c:
		if f := l.notify.Load(); f != nil {
			(*f)(abi.EventRead)
		}
	case <-l.done:
		c.Close()
	}
}

func (l *listener) Notify(f func(proc.Events)) { l.notify.Store(&f) }

func (l *listener) Ready() proc.Events {
	if len(l.queue) > 0 || l.closed.Load() {
		return abi.EventRead
	}
	return 0
}

func (l *listener) Accept() (proc.Socket, error) {
	select {
	case c := <-l.queue:
		return c, nil
	default:
	}
	if l.closed.Load() {
		return nil, proc.Errno(abi.ErrBadHandle)
	}
	return nil, proc.ErrWouldBlock
}

func (l *listener) Read([]byte) (int, error)  { return 0, proc.Errno(abi.ErrInvalid) }
func (l *listener) Write([]byte) (int, error) { return 0, proc.Errno(abi.ErrInvalid) }
func (l *listener) Shutdown(bool, bool) error { return proc.Errno(abi.ErrInvalid) }
func (l *listener) Err() error                { return l.lower.Err() }

func (l *listener) Addrs() (local, remote netip.AddrPort) { return l.lower.Addrs() }

func (l *listener) Close() {
	if l.closed.Swap(true) {
		return
	}
	l.notify.Store(nil)
	close(l.done)
	l.lower.Close()
	for {
		select {
		case c := <-l.queue:
			c.Close()
		default:
			return
		}
	}
}
