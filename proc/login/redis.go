// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"errors"
	"fmt"
	"io"
	"strconv"
)

// Redis logs in to a Redis or Valkey server with the AUTH command. The
// service configures its library without a password; what it sends first
// (HELLO, CLIENT SETINFO) reaches the server on the connection that is
// logged in already.
type Redis struct {
	// Username is empty for a server with one password for everyone.
	Username string
	Password Secret
}

func (*Redis) Before(io.ReadWriter) error { return nil }

func (r *Redis) Login(rw io.ReadWriter, host string) (Filter, error) {
	if r.Password == nil {
		return nil, errors.New("login: Redis needs a password")
	}
	pw, err := r.Password()
	if err != nil {
		return nil, err
	}
	args := []string{"AUTH"}
	if r.Username != "" {
		args = append(args, r.Username)
	}
	args = append(args, pw)
	cmd := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		cmd = append(cmd, "$"+strconv.Itoa(len(a))+"\r\n"+a+"\r\n"...)
	}
	if err := writeAll(rw, cmd); err != nil {
		return nil, err
	}
	// The reply is one line: "+OK" or "-" and the reason.
	var line []byte
	var b [1]byte
	for len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		if len(line) >= 512 {
			return nil, fmt.Errorf("%w: Redis reply to AUTH too long", ErrProtocol)
		}
		if err := readFull(rw, b[:]); err != nil {
			return nil, err
		}
		line = append(line, b[0])
	}
	line = line[:len(line)-2]
	switch {
	case string(line) == "+OK":
		return nil, nil
	case len(line) > 0 && line[0] == '-':
		return nil, fmt.Errorf("%w: %s", ErrRefused, line[1:])
	}
	return nil, fmt.Errorf("%w: Redis reply to AUTH %q", ErrProtocol, line)
}
