// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

// Package token gets a service at ring 3 the tokens with which it tells
// other services who it is. The kernel holds the key and writes the token;
// the service only names the receiver (abi.SysToken).
package token

import (
	"encoding/binary"
	"errors"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ninjacato/tamago-ec2/user"
	"github.com/ninjacato/tamago-ec2/user/abi"
)

// ErrNotAllowed means the kernel makes no tokens for this service, or none
// for the receiver.
var ErrNotAllowed = errors.New("token: the kernel makes no token for this receiver")

// keep is how long Get hands out a token it already has. The kernel keeps
// tokens too, for longer; this only saves the copy on every call.
const keep = 10 * time.Second

type cachedToken struct {
	token  string
	expiry time.Time
	until  time.Time
}

var (
	mu     sync.Mutex
	cached = map[string]cachedToken{}
)

// Get returns a token for the receiver and the time it ends. It may return
// the same token for some seconds.
func Get(audience string) (string, time.Time, error) {
	now := time.Now()
	mu.Lock()
	defer mu.Unlock()
	if c, ok := cached[audience]; ok && now.Before(c.until) {
		return c.token, c.expiry, nil
	}
	tok, expiry, err := Ask(audience)
	if err != nil {
		return "", time.Time{}, err
	}
	if len(cached) >= 64 {
		clear(cached)
	}
	cached[audience] = cachedToken{tok, expiry, now.Add(keep)}
	return tok, expiry, nil
}

// Ask asks the kernel, every time.
func Ask(audience string) (string, time.Time, error) {
	if audience == "" || len(audience) > abi.MaxAudience {
		return "", time.Time{}, ErrNotAllowed
	}
	buf := make([]byte, 8<<10)
	for {
		copy(buf, audience)
		r := int(user.Syscall(abi.SysToken, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(audience)), uintptr(len(buf))))
		switch {
		case r == -abi.ErrAccess:
			return "", time.Time{}, ErrNotAllowed
		case r < 0 && r >= -4095:
			return "", time.Time{}, syscall.Errno(-r)
		case r < 8 || r > abi.MaxToken:
			return "", time.Time{}, syscall.EIO
		case r > len(buf):
			buf = make([]byte, r)
			continue
		}
		expiry := time.Unix(int64(binary.LittleEndian.Uint64(buf)), 0)
		return string(buf[8:r]), expiry, nil
	}
}
