// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"strings"
	"testing"
)

// The example of RFC 7677.
func TestScramVector(t *testing.T) {
	s := newScram(sha256.New, "user", "pencil")
	if _, err := s.first(); err != nil {
		t.Fatal(err)
	}
	s.nonce = "rOprNGfwEbeRWgbNEkqO"
	s.firstBare = "n=user,r=" + s.nonce
	final, err := s.final([]byte("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"))
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if string(final) != want {
		t.Fatalf("client final\n got %s\nwant %s", final, want)
	}
	if err := s.verify([]byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")); err != nil {
		t.Fatal(err)
	}
	if err := s.verify([]byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl85G4=")); err == nil {
		t.Fatal("a wrong server signature was accepted")
	}
}

func TestScramRefusals(t *testing.T) {
	for _, first := range []string{
		"r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",      // not our nonce
		"r=NONCE,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",      // nothing added
		"r=NONCEx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=1",        // too few rounds
		"r=NONCEx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=99999999", // would occupy a CPU
		"r=NONCEx,s=,i=4096",
		"m=ext,r=NONCEx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
	} {
		s := newScram(sha256.New, "user", "pencil")
		s.first()
		s.nonce = "NONCE"
		if _, err := s.final([]byte(first)); err == nil {
			t.Errorf("accepted %q", first)
		}
	}
	if got := strings.Count(uriEncode("a b/c~d+é", true), "%"); got != 5 {
		t.Errorf("uriEncode: %d escapes", got)
	}
}

func TestSaltedPassword(t *testing.T) {
	for _, rounds := range []int{1, 2, 255, 256, 257, 4096} {
		want, _ := pbkdf2.Key(sha512.New, "pass word", []byte("salt"), rounds, 64)
		if got := saltedPassword(sha512.New, "pass word", []byte("salt"), rounds); !bytes.Equal(got, want) {
			t.Errorf("%d rounds differ from PBKDF2", rounds)
		}
	}
}
