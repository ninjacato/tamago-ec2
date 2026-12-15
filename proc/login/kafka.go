// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"strings"
	"time"
)

// Kafka mechanisms.
const (
	// KafkaIAM is AWS_MSK_IAM: the log-in is a request signed with AWS
	// credentials, as Amazon MSK accepts on port 9098.
	KafkaIAM = "AWS_MSK_IAM"
	// KafkaSCRAM256 and KafkaSCRAM512 are user name and password.
	KafkaSCRAM256 = "SCRAM-SHA-256"
	KafkaSCRAM512 = "SCRAM-SHA-512"
)

// Kafka logs in to a Kafka broker with SASL. The service configures its
// library without SASL and without TLS; its first request (ApiVersions)
// reaches the broker on the connection that is logged in already.
//
// A broker can limit how long a log-in is good for, after which it expects
// a new one on the same connection. The service does not know about the
// log-in and cannot renew it: the broker closes the connection and the
// service's library opens another. SessionLifetime receives the limit.
type Kafka struct {
	// Mechanism is one of the constants above.
	Mechanism string
	// Credentials and Region are for KafkaIAM. An empty Region is taken
	// from the broker's name.
	Credentials CredentialsFunc
	Region      string
	// Username and Password are for the SCRAM mechanisms.
	Username string
	Password Secret
	// SessionLifetime, if set, is told how long the broker keeps a
	// log-in (zero: no limit).
	SessionLifetime func(host string, d time.Duration)
	// Now replaces the clock, for tests.
	Now func() time.Time
}

const (
	kafkaSaslHandshake    = 17
	kafkaSaslAuthenticate = 36
	kafkaMaxResponse      = 16 << 10
	kafkaClientID         = "tamago-kernel"
)

func (*Kafka) Before(io.ReadWriter) error { return nil }

// kafkaCall sends a request (version 1 of both calls used here has the
// same header) and returns the body of the response.
func kafkaCall(rw io.ReadWriter, key int16, correlation int32, body []byte) ([]byte, error) {
	req := make([]byte, 4, 64+len(body))
	req = binary.BigEndian.AppendUint16(req, uint16(key))
	req = binary.BigEndian.AppendUint16(req, 1) // version
	req = binary.BigEndian.AppendUint32(req, uint32(correlation))
	req = binary.BigEndian.AppendUint16(req, uint16(len(kafkaClientID)))
	req = append(req, kafkaClientID...)
	req = append(req, body...)
	binary.BigEndian.PutUint32(req, uint32(len(req)-4))
	if err := writeAll(rw, req); err != nil {
		return nil, err
	}
	var size [4]byte
	if err := readFull(rw, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 4 || n > kafkaMaxResponse {
		return nil, fmt.Errorf("%w: Kafka response of %d bytes", ErrProtocol, n)
	}
	resp := make([]byte, n)
	if err := readFull(rw, resp); err != nil {
		return nil, err
	}
	if int32(binary.BigEndian.Uint32(resp)) != correlation {
		return nil, fmt.Errorf("%w: Kafka response to another request", ErrProtocol)
	}
	return resp[4:], nil
}

// kafkaReader takes fields from a response body.
type kafkaReader struct {
	b   []byte
	bad bool
}

func (r *kafkaReader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *kafkaReader) int16() int16 {
	if b := r.take(2); b != nil {
		return int16(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *kafkaReader) int32() int32 {
	if b := r.take(4); b != nil {
		return int32(binary.BigEndian.Uint32(b))
	}
	return 0
}

func (r *kafkaReader) int64() int64 {
	if b := r.take(8); b != nil {
		return int64(binary.BigEndian.Uint64(b))
	}
	return 0
}

// str reads a string that may be absent.
func (r *kafkaReader) str() string {
	n := r.int16()
	if n < 0 {
		return ""
	}
	return string(r.take(int(n)))
}

func (k *Kafka) Login(rw io.ReadWriter, host string) (Filter, error) {
	var h func() hash.Hash
	switch k.Mechanism {
	case KafkaIAM:
		if k.Credentials == nil {
			return nil, errors.New("login: Kafka with IAM needs credentials")
		}
	case KafkaSCRAM256:
		h = sha256.New
	case KafkaSCRAM512:
		h = sha512.New
	default:
		return nil, fmt.Errorf("login: Kafka mechanism %q is not supported", k.Mechanism)
	}
	if h != nil && (k.Username == "" || k.Password == nil) {
		return nil, errors.New("login: Kafka with SCRAM needs a user name and a password")
	}

	// Which mechanism.
	body := binary.BigEndian.AppendUint16(nil, uint16(len(k.Mechanism)))
	body = append(body, k.Mechanism...)
	resp, err := kafkaCall(rw, kafkaSaslHandshake, 1, body)
	if err != nil {
		return nil, err
	}
	r := kafkaReader{b: resp}
	if code := r.int16(); code != 0 || r.bad {
		return nil, fmt.Errorf("%w: the Kafka broker does not accept %s (error %d)", ErrRefused, k.Mechanism, code)
	}

	// authenticate sends one message of the mechanism and returns the
	// broker's.
	correlation := int32(1)
	var lifetime time.Duration
	authenticate := func(msg []byte) ([]byte, error) {
		correlation++
		body := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
		body = append(body, msg...)
		resp, err := kafkaCall(rw, kafkaSaslAuthenticate, correlation, body)
		if err != nil {
			return nil, err
		}
		r := kafkaReader{b: resp}
		code := r.int16()
		text := r.str()
		n := r.int32()
		var answer []byte
		if n > 0 {
			answer = r.take(int(n))
		}
		ms := r.int64()
		if r.bad {
			return nil, fmt.Errorf("%w: Kafka log-in response", ErrProtocol)
		}
		if code != 0 {
			return nil, fmt.Errorf("%w: Kafka error %d: %s", ErrRefused, code, text)
		}
		if ms > 0 {
			lifetime = time.Duration(ms) * time.Millisecond
		}
		return answer, nil
	}

	if h == nil {
		msg, err := k.iamMessage(host)
		if err != nil {
			return nil, err
		}
		answer, err := authenticate(msg)
		if err != nil {
			return nil, err
		}
		if len(answer) == 0 {
			return nil, fmt.Errorf("%w: empty answer to the IAM log-in", ErrRefused)
		}
	} else {
		pw, err := k.Password()
		if err != nil {
			return nil, err
		}
		sc := newScram(h, k.Username, pw)
		first, err := sc.first()
		if err != nil {
			return nil, err
		}
		serverFirst, err := authenticate(first)
		if err != nil {
			return nil, err
		}
		final, err := sc.final(serverFirst)
		if err != nil {
			return nil, err
		}
		serverFinal, err := authenticate(final)
		if err != nil {
			return nil, err
		}
		if err := sc.verify(serverFinal); err != nil {
			return nil, err
		}
	}
	if k.SessionLifetime != nil {
		k.SessionLifetime(host, lifetime)
	}
	return nil, nil
}

// kafkaRegion finds the region in a broker's name, such as
// b-1.name.id.c2.kafka.eu-central-1.amazonaws.com.
func kafkaRegion(host string) string {
	for _, suffix := range []string{".amazonaws.com", ".amazonaws.com.cn"} {
		if rest, ok := strings.CutSuffix(host, suffix); ok {
			if i := strings.LastIndexByte(rest, '.'); i >= 0 {
				return rest[i+1:]
			}
		}
	}
	return ""
}

// iamMessage is the log-in for AWS_MSK_IAM: the parameters of a signed
// request to connect, as JSON.
func (k *Kafka) iamMessage(host string) ([]byte, error) {
	region := k.Region
	if region == "" {
		region = kafkaRegion(host)
	}
	if region == "" {
		return nil, fmt.Errorf("login: no region for the Kafka broker %q", host)
	}
	creds, err := k.Credentials()
	if err != nil {
		return nil, err
	}
	now := time.Now
	if k.Now != nil {
		now = k.Now
	}
	v := presign(creds, region, "kafka-cluster", host, url.Values{"Action": {"kafka-cluster:Connect"}}, 5*time.Minute, now())
	fields := map[string]string{
		"version":    "2020_10_22",
		"host":       host,
		"user-agent": kafkaClientID,
	}
	for key, values := range v {
		fields[strings.ToLower(key)] = values[0]
	}
	return json.Marshal(fields)
}
