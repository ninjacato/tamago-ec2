// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
)

// Postgres logs in to a PostgreSQL server (protocol 3.0).
//
// A PostgreSQL client library always starts the conversation itself: it
// sends a start-up message that names user and database and expects the
// server to ask for a password or to say that none is needed. The kernel
// has had that conversation already when the service gets the connection,
// so the Filter this log-in returns answers the service in the server's
// place: it takes the service's start-up message, does not pass it on, and
// replies that the log-in is complete. From then on the connection passes
// unchanged; the next thing the service reads is what the server sent after
// its own "complete": its parameters and that it is ready.
//
// The service therefore configures its library without a password and
// without TLS. The user and database it names are ignored.
type Postgres struct {
	User     string
	Database string
	Password Secret
	// Params are further start-up parameters, such as application_name.
	Params map[string]string
	// AllowCleartext lets the server ask for the password itself. A
	// server asks for it when the password is checked elsewhere (RDS
	// with IAM tokens); otherwise it is a sign of a server set up
	// wrongly, or of a wrong server. The connection is protected by TLS
	// in either case.
	AllowCleartext bool
}

// PostgreSQL's numbers.
const (
	pgSSLRequest    = 80877103
	pgGSSENCRequest = 80877104
	pgCancelRequest = 80877102
	pgProtocol3     = 3 << 16
	// pgMaxMessage bounds a message read during the log-in, and the
	// service's start-up message.
	pgMaxMessage = 16 << 10
)

var pgAuthOK = []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}

// Before asks the server for TLS. PostgreSQL starts TLS only on request.
func (p *Postgres) Before(rw io.ReadWriter) error {
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:], 8)
	binary.BigEndian.PutUint32(req[4:], pgSSLRequest)
	if err := writeAll(rw, req[:]); err != nil {
		return err
	}
	var answer [1]byte
	if err := readFull(rw, answer[:]); err != nil {
		return err
	}
	if answer[0] != 'S' {
		return errors.New("login: the PostgreSQL server does not offer TLS")
	}
	return nil
}

// pgMessage reads one message: its type and its body.
func pgMessage(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if err := readFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n < 4 || n > pgMaxMessage {
		return 0, nil, fmt.Errorf("%w: PostgreSQL message %q of %d bytes", ErrProtocol, head[0], n)
	}
	body := make([]byte, n-4)
	if err := readFull(r, body); err != nil {
		return 0, nil, err
	}
	return head[0], body, nil
}

func pgFrame(kind byte, body ...[]byte) []byte {
	n := 4
	for _, b := range body {
		n += len(b)
	}
	var out []byte
	if kind != 0 {
		out = append(out, kind)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(n))
	for _, b := range body {
		out = append(out, b...)
	}
	return out
}

func cstring(s string) []byte { return append([]byte(s), 0) }

// pgError turns an ErrorResponse into an error: severity, code and message.
func pgError(body []byte) error {
	fields := map[byte]string{}
	for len(body) > 1 {
		kind := body[0]
		end := 1
		for end < len(body) && body[end] != 0 {
			end++
		}
		fields[kind] = string(body[1:end])
		if end >= len(body) {
			break
		}
		body = body[end+1:]
	}
	return fmt.Errorf("%w: %s %s: %s", ErrRefused, fields['S'], fields['C'], fields['M'])
}

// Login sends the start-up message and answers the server's question for
// the password.
func (p *Postgres) Login(rw io.ReadWriter, host string) (Filter, error) {
	if p.User == "" {
		return nil, errors.New("login: PostgreSQL needs a user")
	}
	var params []byte
	params = binary.BigEndian.AppendUint32(params, pgProtocol3)
	add := func(k, v string) {
		params = append(params, cstring(k)...)
		params = append(params, cstring(v)...)
	}
	add("user", p.User)
	if p.Database != "" {
		add("database", p.Database)
	}
	keys := make([]string, 0, len(p.Params))
	for k := range p.Params {
		if k != "user" && k != "database" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		add(k, p.Params[k])
	}
	params = append(params, 0)
	if err := writeAll(rw, pgFrame(0, params)); err != nil {
		return nil, err
	}

	password := func() (string, error) {
		if p.Password == nil {
			return "", errors.New("login: the PostgreSQL server wants a password and none is configured")
		}
		return p.Password()
	}
	var sc *scram
	verified := false
	for {
		kind, body, err := pgMessage(rw)
		if err != nil {
			return nil, err
		}
		switch kind {
		case 'E':
			return nil, pgError(body)
		case 'N': // a notice
			continue
		case 'R':
		default:
			return nil, fmt.Errorf("%w: PostgreSQL message %q during the log-in", ErrProtocol, kind)
		}
		if len(body) < 4 {
			return nil, ErrProtocol
		}
		switch code := binary.BigEndian.Uint32(body); code {
		case 0: // complete
			if sc != nil && !verified {
				return nil, errors.New("login: the PostgreSQL server ended SCRAM without proving itself")
			}
			return &pgFront{}, nil
		case 3: // the password itself
			if !p.AllowCleartext {
				return nil, errors.New("login: the PostgreSQL server asks for the password itself, which is not allowed here")
			}
			pw, err := password()
			if err != nil {
				return nil, err
			}
			if err := writeAll(rw, pgFrame('p', cstring(pw))); err != nil {
				return nil, err
			}
		case 5: // MD5 with a salt
			if len(body) != 8 {
				return nil, ErrProtocol
			}
			pw, err := password()
			if err != nil {
				return nil, err
			}
			inner := md5.Sum([]byte(pw + p.User))
			outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), body[4:8]...))
			if err := writeAll(rw, pgFrame('p', cstring("md5"+hex.EncodeToString(outer[:])))); err != nil {
				return nil, err
			}
		case 10: // SASL: the mechanisms on offer
			if sc != nil {
				return nil, ErrProtocol
			}
			offered := false
			for _, m := range splitStrings(body[4:]) {
				if m == "SCRAM-SHA-256" {
					offered = true
				}
			}
			if !offered {
				return nil, errors.New("login: the PostgreSQL server does not offer SCRAM-SHA-256")
			}
			pw, err := password()
			if err != nil {
				return nil, err
			}
			// PostgreSQL takes the user from the start-up message
			// and ignores the one in SCRAM.
			sc = newScram(sha256.New, "", pw)
			first, err := sc.first()
			if err != nil {
				return nil, err
			}
			msg := pgFrame('p', cstring("SCRAM-SHA-256"), binary.BigEndian.AppendUint32(nil, uint32(len(first))), first)
			if err := writeAll(rw, msg); err != nil {
				return nil, err
			}
		case 11: // SASL: the server's first message
			if sc == nil || sc.serverSig != nil {
				return nil, ErrProtocol
			}
			final, err := sc.final(body[4:])
			if err != nil {
				return nil, err
			}
			if err := writeAll(rw, pgFrame('p', final)); err != nil {
				return nil, err
			}
		case 12: // SASL: the server's proof
			if sc == nil || sc.serverSig == nil {
				return nil, ErrProtocol
			}
			if err := sc.verify(body[4:]); err != nil {
				return nil, err
			}
			verified = true
		default:
			return nil, fmt.Errorf("login: PostgreSQL authentication method %d is not supported", code)
		}
	}
}

func splitStrings(b []byte) []string {
	var out []string
	for len(b) > 0 && b[0] != 0 {
		end := 0
		for end < len(b) && b[end] != 0 {
			end++
		}
		out = append(out, string(b[:end]))
		if end >= len(b) {
			break
		}
		b = b[end+1:]
	}
	return out
}

// pgFront answers the service's start-up in the server's place.
type pgFront struct {
	buf  []byte
	done bool
}

func (f *pgFront) Hold() bool { return !f.done }
func (f *pgFront) Done() bool { return f.done }

func (f *pgFront) Outbound(p []byte) (forward, reply []byte, err error) {
	if f.done {
		return p, nil, nil
	}
	f.buf = append(f.buf, p...)
	for {
		if len(f.buf) < 8 {
			return nil, reply, nil
		}
		n := binary.BigEndian.Uint32(f.buf)
		code := binary.BigEndian.Uint32(f.buf[4:])
		if n < 8 || n > pgMaxMessage {
			return nil, nil, fmt.Errorf("%w: start-up message of %d bytes from the service", ErrProtocol, n)
		}
		switch code {
		case pgSSLRequest, pgGSSENCRequest:
			// The service's library asks for encryption of its
			// own. The kernel has seen to that: the answer is
			// "no, go on without".
			if n != 8 {
				return nil, nil, ErrProtocol
			}
			f.buf = f.buf[8:]
			reply = append(reply, 'N')
		case pgProtocol3:
			if uint32(len(f.buf)) < n {
				return nil, reply, nil
			}
			rest := f.buf[n:]
			f.buf, f.done = nil, true
			return rest, append(reply, pgAuthOK...), nil
		case pgCancelRequest:
			return nil, nil, fmt.Errorf("%w: cancelling a query over a second connection is not supported", ErrDenied)
		default:
			return nil, nil, fmt.Errorf("%w: PostgreSQL protocol %d.%d from the service", ErrProtocol, code>>16, code&0xffff)
		}
	}
}
