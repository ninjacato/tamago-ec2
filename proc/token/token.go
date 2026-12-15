// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

// Package token makes the tokens with which a service at ring 3 tells
// other services who it is. The kernel holds the key and writes the whole
// token: the service names the receiver and nothing else, so a service that
// has been taken over cannot sign anything of its choosing, cannot get a
// token for a receiver that is not listed, and cannot take the key along.
//
// A token is a JSON Web Token (RFC 7519) in the compact form of RFC 7515.
// Its header has the algorithm, the type "JWT" and the name of the key
// ("kid"); its claims are the issuer ("iss"), the one receiver ("aud"), the
// time it was made ("iat") and the time it ends ("exp"). The algorithm
// follows from the key: ES256 for a P-256 key, ML-DSA-65 for an ML-DSA-65
// key.
package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"sync"
	"time"
)

// DefaultLifetime is how long a token is valid unless Config says
// otherwise.
const DefaultLifetime = 5 * time.Minute

// ErrAudience is returned for a receiver that is not in Config.Audiences.
var ErrAudience = errors.New("token: no tokens for this receiver")

// Config says as whom the kernel signs and for whom.
type Config struct {
	// Key signs. A P-256 or an ML-DSA-65 key.
	Key crypto.Signer
	// KeyID is the name under which receivers know the public key.
	KeyID string
	// Issuer is the name of the service.
	Issuer string
	// Audiences lists the receivers the service may get tokens for.
	Audiences []string
	// Lifetime of a token; zero means DefaultLifetime.
	Lifetime time.Duration
	// Now replaces the kernel's clock, for tests.
	Now func() time.Time
}

// Issuer makes tokens.
type Issuer struct {
	cfg    Config
	header string
	sign   func(input []byte) ([]byte, error)

	mu     sync.Mutex
	cached map[string]cachedToken
}

type cachedToken struct {
	token  string
	made   time.Time
	expiry time.Time
}

// earliest is a time before which no token is made: a kernel whose clock
// has not been set must not sign tokens that ended decades ago, or that
// become valid when the clock of a receiver is as wrong.
var earliest = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// New checks the configuration and signs once, so that a key that cannot
// sign is found at start-up.
func New(cfg Config) (*Issuer, error) {
	if cfg.Key == nil {
		return nil, errors.New("token: no key")
	}
	if cfg.KeyID == "" || cfg.Issuer == "" {
		return nil, errors.New("token: the key's name and the issuer are required")
	}
	if len(cfg.Audiences) == 0 || slices.Contains(cfg.Audiences, "") {
		return nil, errors.New("token: at least one receiver is required, and none may be empty")
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = DefaultLifetime
	}
	if cfg.Lifetime < 5*time.Second {
		return nil, errors.New("token: a lifetime under five seconds")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Audiences = slices.Clone(cfg.Audiences)
	i := &Issuer{cfg: cfg, cached: map[string]cachedToken{}}
	var alg string
	switch pub := cfg.Key.Public().(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return nil, errors.New("token: an ECDSA key must be P-256")
		}
		alg, i.sign = "ES256", i.signES256
	case *mldsa.PublicKey:
		if pub.Parameters() != mldsa.MLDSA65() {
			return nil, errors.New("token: an ML-DSA key must be ML-DSA-65")
		}
		alg, i.sign = "ML-DSA-65", i.signMLDSA
	default:
		return nil, fmt.Errorf("token: cannot sign with a %T", cfg.Key)
	}
	kid, err := json.Marshal(cfg.KeyID)
	if err != nil {
		return nil, err
	}
	i.header = encode([]byte(`{"alg":"` + alg + `","kid":` + string(kid) + `,"typ":"JWT"}`))
	if _, err := i.sign([]byte("check")); err != nil {
		return nil, fmt.Errorf("token: the key does not sign: %w", err)
	}
	return i, nil
}

// signES256 signs as RFC 7518 section 3.4 says: the two numbers of the
// signature, 32 bytes each.
func (i *Issuer) signES256(input []byte) ([]byte, error) {
	digest := sha256.Sum256(input)
	der, err := i.cfg.Key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return nil, errors.New("the key returned no ECDSA signature")
	}
	if sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return nil, errors.New("the key returned no P-256 signature")
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out, nil
}

// signMLDSA signs the input itself, with no context.
func (i *Issuer) signMLDSA(input []byte) ([]byte, error) {
	return i.cfg.Key.Sign(rand.Reader, input, crypto.Hash(0))
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Token returns a token for the receiver and the time it ends. A token is
// given out again while less than a fifth of its lifetime has passed, so
// that a service which asks all the time makes the kernel sign rarely.
func (i *Issuer) Token(audience string) (string, time.Time, error) {
	if !slices.Contains(i.cfg.Audiences, audience) {
		return "", time.Time{}, ErrAudience
	}
	now := i.cfg.Now()
	if now.Before(earliest) {
		return "", time.Time{}, errors.New("token: the clock is not set")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if c, ok := i.cached[audience]; ok && !now.Before(c.made) && now.Sub(c.made) < i.cfg.Lifetime/5 {
		return c.token, c.expiry, nil
	}
	iat := now.Unix()
	expiry := time.Unix(iat, 0).Add(i.cfg.Lifetime)
	iss, _ := json.Marshal(i.cfg.Issuer)
	aud, _ := json.Marshal(audience)
	claims := `{"aud":` + string(aud) + `,"exp":` + strconv.FormatInt(expiry.Unix(), 10) +
		`,"iat":` + strconv.FormatInt(iat, 10) + `,"iss":` + string(iss) + `}`
	input := i.header + "." + encode([]byte(claims))
	sig, err := i.sign([]byte(input))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("token: %w", err)
	}
	t := input + "." + encode(sig)
	i.cached[audience] = cachedToken{token: t, made: now, expiry: expiry}
	return t, expiry, nil
}
