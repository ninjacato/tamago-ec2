// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Credentials are AWS credentials, such as those of the instance's role.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// CredentialsFunc returns the credentials to sign with now. It is called
// for every signature, so it should keep what it fetched until that is
// about to expire.
type CredentialsFunc func() (Credentials, error)

const (
	sigAlgorithm = "AWS4-HMAC-SHA256"
	sigTime      = "20060102T150405Z"
	emptyHash    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// signature is AWS Signature Version 4 over a canonical request.
func signature(secret, date, region, service, timestamp, canonical string) string {
	key := hmacSHA256([]byte("AWS4"+secret), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	toSign := sigAlgorithm + "\n" + timestamp + "\n" + date + "/" + region + "/" + service + "/aws4_request\n" + hexSHA256([]byte(canonical))
	return hex.EncodeToString(hmacSHA256(key, toSign))
}

// uriEncode encodes all bytes but the unreserved ones of RFC 3986, and
// leaves "/" alone when slash is false.
func uriEncode(s string, slash bool) string {
	const upper = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !slash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(upper[c>>4])
			b.WriteByte(upper[c&15])
		}
	}
	return b.String()
}

// canonicalQuery sorts and encodes query parameters.
func canonicalQuery(v url.Values) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		values := append([]string(nil), v[k]...)
		sort.Strings(values)
		for _, value := range values {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(value, true))
		}
	}
	return strings.Join(parts, "&")
}

// presign returns the query parameters of a signed GET request for "/"
// on host that carries its signature in the query, valid for the given
// time. extra are the request's own parameters.
func presign(c Credentials, region, service, host string, extra url.Values, valid time.Duration, now time.Time) url.Values {
	timestamp := now.UTC().Format(sigTime)
	date := timestamp[:8]
	v := url.Values{}
	for k, values := range extra {
		v[k] = values
	}
	v.Set("X-Amz-Algorithm", sigAlgorithm)
	v.Set("X-Amz-Credential", c.AccessKeyID+"/"+date+"/"+region+"/"+service+"/aws4_request")
	v.Set("X-Amz-Date", timestamp)
	v.Set("X-Amz-Expires", itoa(int(valid/time.Second)))
	v.Set("X-Amz-SignedHeaders", "host")
	if c.SessionToken != "" {
		v.Set("X-Amz-Security-Token", c.SessionToken)
	}
	canonical := "GET\n/\n" + canonicalQuery(v) + "\nhost:" + host + "\n\nhost\n" + emptyHash
	v.Set("X-Amz-Signature", signature(c.SecretAccessKey, date, region, service, timestamp, canonical))
	return v
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
