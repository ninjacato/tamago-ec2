// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"runtime"
	"strconv"
	"strings"
)

// scram is the client side of SCRAM (RFC 5802) without channel binding.
// PostgreSQL uses it with SHA-256, Kafka with SHA-256 or SHA-512.
type scram struct {
	hash     func() hash.Hash
	user     string
	password string

	nonce      string
	firstBare  string
	serverSig  []byte
	iterations int
}

// Limits on what a server may ask for: a server that names a huge
// iteration count would keep a kernel CPU busy, since kernel code is not
// preempted.
const (
	scramMinIterations = 4096
	scramMaxIterations = 100000
)

func newScram(h func() hash.Hash, user, password string) *scram {
	return &scram{hash: h, user: user, password: password}
}

// first returns the client's first message.
func (s *scram) first() ([]byte, error) {
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	s.nonce = base64.StdEncoding.EncodeToString(raw[:])
	name := strings.NewReplacer("=", "=3D", ",", "=2C").Replace(s.user)
	s.firstBare = "n=" + name + ",r=" + s.nonce
	return []byte("n,," + s.firstBare), nil
}

// final takes the server's first message and returns the client's final
// one, which carries the proof that the client knows the password.
func (s *scram) final(serverFirst []byte) ([]byte, error) {
	var nonce, salt64, iter string
	for _, f := range strings.Split(string(serverFirst), ",") {
		switch {
		case strings.HasPrefix(f, "r="):
			nonce = f[2:]
		case strings.HasPrefix(f, "s="):
			salt64 = f[2:]
		case strings.HasPrefix(f, "i="):
			iter = f[2:]
		case strings.HasPrefix(f, "m="):
			return nil, errors.New("login: SCRAM extension not supported")
		}
	}
	if !strings.HasPrefix(nonce, s.nonce) || len(nonce) == len(s.nonce) {
		return nil, errors.New("login: SCRAM nonce from the server does not extend ours")
	}
	salt, err := base64.StdEncoding.DecodeString(salt64)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("login: SCRAM salt")
	}
	n, err := strconv.Atoi(iter)
	if err != nil || n < scramMinIterations || n > scramMaxIterations {
		return nil, fmt.Errorf("login: SCRAM iteration count %q outside %d to %d", iter, scramMinIterations, scramMaxIterations)
	}
	s.iterations = n
	size := s.hash().Size()
	salted := saltedPassword(s.hash, s.password, salt, n)
	mac := func(key []byte, msg string) []byte {
		m := hmac.New(s.hash, key)
		m.Write([]byte(msg))
		return m.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	h := s.hash()
	h.Write(clientKey)
	storedKey := h.Sum(nil)
	withoutProof := "c=biws,r=" + nonce
	authMessage := s.firstBare + "," + string(serverFirst) + "," + withoutProof
	sig := mac(storedKey, authMessage)
	proof := make([]byte, size)
	subtle.XORBytes(proof, clientKey, sig)
	s.serverSig = mac(mac(salted, "Server Key"), authMessage)
	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

// verify checks the server's final message: only a server that knows the
// password's verifier can produce it.
func (s *scram) verify(serverFinal []byte) error {
	for _, f := range bytes.Split(serverFinal, []byte(",")) {
		if bytes.HasPrefix(f, []byte("e=")) {
			return fmt.Errorf("%w: %s", ErrRefused, f[2:])
		}
		if bytes.HasPrefix(f, []byte("v=")) {
			got, err := base64.StdEncoding.DecodeString(string(f[2:]))
			if err != nil || !hmac.Equal(got, s.serverSig) {
				return errors.New("login: the server does not know the password (SCRAM server signature)")
			}
			return nil
		}
	}
	return errors.New("login: SCRAM final message without a signature")
}

// saltedPassword is SCRAM's Hi function: PBKDF2 with HMAC and one block of
// output. The thousands of rounds are what makes guessing a password
// costly, and they cost the kernel the same: several milliseconds on a CPU
// whose SHA-256 runs without the CPU's instructions for it. Kernel code is
// not preempted, so the loop lets other goroutines run every few rounds;
// the network would wait otherwise.
func saltedPassword(h func() hash.Hash, password string, salt []byte, rounds int) []byte {
	mac := hmac.New(h, []byte(password))
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < rounds; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		subtle.XORBytes(out, out, u)
		if i%256 == 0 {
			runtime.Gosched()
		}
	}
	return out
}
