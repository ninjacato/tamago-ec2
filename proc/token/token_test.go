// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func keys(t *testing.T) map[string]crypto.Signer {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]crypto.Signer{"ES256": ec, "ML-DSA-65": pq}
}

func TestToken(t *testing.T) {
	for alg, key := range keys(t) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 5e8, time.UTC)
		i, err := New(Config{Key: key, KeyID: `svc "a"/1`, Issuer: "svc", Audiences: []string{"one", "two"}, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(alg, err)
		}
		tok, expiry, err := i.Token("one")
		if err != nil {
			t.Fatal(alg, err)
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: %d parts", alg, len(parts))
		}
		var header struct{ Alg, Kid, Typ string }
		var claims struct {
			Aud, Iss string
			Exp, Iat int64
		}
		for n, v := range []any{&header, &claims} {
			b, err := base64.RawURLEncoding.DecodeString(parts[n])
			if err != nil {
				t.Fatal(alg, err)
			}
			if err := json.Unmarshal(b, v); err != nil {
				t.Fatal(alg, err)
			}
		}
		if header.Alg != alg || header.Kid != `svc "a"/1` || header.Typ != "JWT" {
			t.Errorf("%s: header %+v", alg, header)
		}
		if claims.Aud != "one" || claims.Iss != "svc" || claims.Iat != now.Unix() || claims.Exp != now.Unix()+300 || expiry.Unix() != claims.Exp {
			t.Errorf("%s: claims %+v", alg, claims)
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(alg, err)
		}
		input := []byte(parts[0] + "." + parts[1])
		switch pub := key.Public().(type) {
		case *ecdsa.PublicKey:
			digest := sha256.Sum256(input)
			if len(sig) != 64 || !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
				t.Errorf("%s: bad signature", alg)
			}
		case *mldsa.PublicKey:
			if err := mldsa.Verify(pub, input, sig, nil); err != nil {
				t.Errorf("%s: %v", alg, err)
			}
		}

		// Given out again for a minute, then made anew.
		now = now.Add(59 * time.Second)
		if again, _, _ := i.Token("one"); again != tok {
			t.Errorf("%s: a new token after 59 s", alg)
		}
		if other, _, _ := i.Token("two"); other == tok {
			t.Errorf("%s: one token for two receivers", alg)
		}
		now = now.Add(2 * time.Second)
		if again, _, _ := i.Token("one"); again == tok {
			t.Errorf("%s: the old token after 61 s", alg)
		}
		if _, _, err := i.Token("three"); err != ErrAudience {
			t.Errorf("%s: a receiver that is not listed: %v", alg, err)
		}
		now = time.Unix(0, 0)
		if _, _, err := i.Token("two"); err == nil {
			t.Errorf("%s: a token from a clock that is not set", alg)
		}
	}
}

func TestConfig(t *testing.T) {
	key := keys(t)["ES256"]
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for name, cfg := range map[string]Config{
		"no key":       {KeyID: "a/1", Issuer: "a", Audiences: []string{"b"}},
		"no key name":  {Key: key, Issuer: "a", Audiences: []string{"b"}},
		"no issuer":    {Key: key, KeyID: "a/1", Audiences: []string{"b"}},
		"no receivers": {Key: key, KeyID: "a/1", Issuer: "a"},
		"empty":        {Key: key, KeyID: "a/1", Issuer: "a", Audiences: []string{""}},
		"P-384":        {Key: p384, KeyID: "a/1", Issuer: "a", Audiences: []string{"b"}},
		"short":        {Key: key, KeyID: "a/1", Issuer: "a", Audiences: []string{"b"}, Lifetime: time.Second},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
