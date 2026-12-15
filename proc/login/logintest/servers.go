// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

// Package logintest has small stand-ins for the servers that package login
// logs in to: just enough of PostgreSQL, Redis, Kafka and an AWS endpoint
// to check a log-in and answer one question afterwards. The tests of
// package login use them, and so do the tests that run a service at ring 3
// in an emulator, where no real server is at hand. They check what a
// client sends with code that is independent of package login: their own
// SCRAM, and the AWS SDK's signer.
package logintest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// scramServer runs the server's side of SCRAM. exchange sends a message to
// the client and returns its answer.
func scramServer(h func() hash.Hash, password string, clientFirst []byte, exchange func(serverFirst []byte) ([]byte, error)) (serverFinal []byte, err error) {
	first := string(clientFirst)
	bare, ok := strings.CutPrefix(first, "n,,")
	if !ok {
		return nil, errors.New("scram: client first message")
	}
	var clientNonce string
	for _, f := range strings.Split(bare, ",") {
		if strings.HasPrefix(f, "r=") {
			clientNonce = f[2:]
		}
	}
	if clientNonce == "" {
		return nil, errors.New("scram: no nonce")
	}
	salt := []byte("0123456789abcdef")
	const iterations = 4096
	nonce := clientNonce + "c2VydmVyLW5vbmNl"
	serverFirst := "r=" + nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"
	clientFinal, err := exchange([]byte(serverFirst))
	if err != nil {
		return nil, err
	}
	final := string(clientFinal)
	i := strings.LastIndex(final, ",p=")
	if i < 0 || !strings.HasPrefix(final, "c=biws,r="+nonce) {
		return nil, errors.New("scram: client final message")
	}
	proof, err := base64.StdEncoding.DecodeString(final[i+3:])
	if err != nil {
		return nil, err
	}
	salted, err := pbkdf2.Key(h, password, salt, iterations, h().Size())
	if err != nil {
		return nil, err
	}
	mac := func(key []byte, msg string) []byte {
		m := hmac.New(h, key)
		m.Write([]byte(msg))
		return m.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	hh := h()
	hh.Write(clientKey)
	stored := hh.Sum(nil)
	auth := bare + "," + serverFirst + "," + final[:i]
	sig := mac(stored, auth)
	if len(proof) != len(sig) {
		return nil, errors.New("scram: proof length")
	}
	got := make([]byte, len(sig))
	subtle.XORBytes(got, proof, sig)
	if !hmac.Equal(got, clientKey) {
		return nil, errors.New("scram: wrong password")
	}
	return []byte("v=" + base64.StdEncoding.EncodeToString(mac(mac(salted, "Server Key"), auth))), nil
}

// PostgresTLS answers a PostgreSQL client's request for TLS on the plain
// connection. The caller starts TLS afterwards.
func PostgresTLS(rw io.ReadWriter) error {
	var req [8]byte
	if _, err := io.ReadFull(rw, req[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(req[:]) != 8 || binary.BigEndian.Uint32(req[4:]) != 80877103 {
		return errors.New("postgres: the client did not ask for TLS first")
	}
	_, err := rw.Write([]byte{'S'})
	return err
}

func pgMsg(kind byte, body []byte) []byte {
	out := []byte{kind}
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)+4))
	return append(out, body...)
}

func pgRead(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n < 4 || n > 1<<20 {
		return 0, nil, errors.New("postgres: message length")
	}
	body := make([]byte, n-4)
	_, err := io.ReadFull(r, body)
	return head[0], body, err
}

// Postgres serves one PostgreSQL connection on which TLS is up. users maps
// user names to passwords; the log-in is SCRAM-SHA-256. After it every
// simple query is answered with one row of one column: "user=<user>
// database=<database> query=<the query>".
func Postgres(rw io.ReadWriter, users map[string]string) error {
	var size [4]byte
	if _, err := io.ReadFull(rw, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 8 || n > 10000 {
		return errors.New("postgres: start-up length")
	}
	start := make([]byte, n-4)
	if _, err := io.ReadFull(rw, start); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(start) != 3<<16 {
		return errors.New("postgres: protocol version")
	}
	params := map[string]string{}
	fields := bytes.Split(bytes.TrimRight(start[4:], "\x00"), []byte{0})
	for i := 0; i+1 < len(fields); i += 2 {
		params[string(fields[i])] = string(fields[i+1])
	}
	user := params["user"]
	fail := func(msg string) error {
		rw.Write(pgMsg('E', []byte("SFATAL\x00C28P01\x00M"+msg+"\x00\x00")))
		return errors.New("postgres: " + msg)
	}
	password, ok := users[user]
	if !ok {
		return fail("no such user " + user)
	}
	if _, err := rw.Write(pgMsg('R', append(binary.BigEndian.AppendUint32(nil, 10), "SCRAM-SHA-256\x00\x00"...))); err != nil {
		return err
	}
	kind, body, err := pgRead(rw)
	if err != nil {
		return err
	}
	mech, rest, _ := bytes.Cut(body, []byte{0})
	if kind != 'p' || string(mech) != "SCRAM-SHA-256" || len(rest) < 4 {
		return fail("bad SASL start")
	}
	final, err := scramServer(sha256.New, password, rest[4:], func(serverFirst []byte) ([]byte, error) {
		if _, err := rw.Write(pgMsg('R', append(binary.BigEndian.AppendUint32(nil, 11), serverFirst...))); err != nil {
			return nil, err
		}
		kind, body, err := pgRead(rw)
		if err != nil {
			return nil, err
		}
		if kind != 'p' {
			return nil, errors.New("postgres: expected the SASL response")
		}
		return body, nil
	})
	if err != nil {
		return fail(err.Error())
	}
	var out []byte
	out = append(out, pgMsg('R', append(binary.BigEndian.AppendUint32(nil, 12), final...))...)
	out = append(out, pgMsg('R', []byte{0, 0, 0, 0})...)
	out = append(out, pgMsg('S', []byte("server_version\x0017.0\x00"))...)
	out = append(out, pgMsg('S', []byte("client_encoding\x00UTF8\x00"))...)
	out = append(out, pgMsg('S', []byte("standard_conforming_strings\x00on\x00"))...)
	out = append(out, pgMsg('K', []byte{0, 0, 0, 1, 0, 0, 0, 2})...)
	out = append(out, pgMsg('Z', []byte{'I'})...)
	if _, err := rw.Write(out); err != nil {
		return err
	}
	for {
		kind, body, err := pgRead(rw)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		switch kind {
		case 'X':
			return nil
		case 'Q':
			value := "user=" + user + " database=" + params["database"] + " query=" + string(bytes.TrimRight(body, "\x00"))
			var out []byte
			// One text column named "answer".
			desc := []byte{0, 1}
			desc = append(desc, "answer\x00"...)
			desc = append(desc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
			out = append(out, pgMsg('T', desc)...)
			row := []byte{0, 1}
			row = binary.BigEndian.AppendUint32(row, uint32(len(value)))
			row = append(row, value...)
			out = append(out, pgMsg('D', row)...)
			out = append(out, pgMsg('C', []byte("SELECT 1\x00"))...)
			out = append(out, pgMsg('Z', []byte{'I'})...)
			if _, err := rw.Write(out); err != nil {
				return err
			}
		default:
			return fail(fmt.Sprintf("message %q is not supported here", kind))
		}
	}
}

// Redis serves one connection: until "AUTH [user] password" has succeeded
// every command is refused, afterwards PING is answered with PONG and
// everything else with the number of its arguments.
func Redis(rw io.ReadWriter, user, password string) error {
	r := bufio.NewReader(rw)
	line := func() (string, error) {
		s, err := r.ReadString('\n')
		return strings.TrimRight(s, "\r\n"), err
	}
	authed := false
	for {
		head, err := line()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		var count int
		if _, err := fmt.Sscanf(head, "*%d", &count); err != nil || count < 1 || count > 16 {
			return errors.New("redis: expected an array")
		}
		args := make([]string, count)
		for i := range args {
			var n int
			l, err := line()
			if err != nil {
				return err
			}
			if _, err := fmt.Sscanf(l, "$%d", &n); err != nil || n < 0 || n > 1<<16 {
				return errors.New("redis: expected a string")
			}
			b := make([]byte, n+2)
			if _, err := io.ReadFull(r, b); err != nil {
				return err
			}
			args[i] = string(b[:n])
		}
		var reply string
		switch cmd := strings.ToUpper(args[0]); {
		case cmd == "AUTH":
			ok := len(args) == 2 && user == "" && args[1] == password ||
				len(args) == 3 && args[1] == user && args[2] == password
			if ok {
				authed, reply = true, "+OK\r\n"
			} else {
				reply = "-WRONGPASS invalid username-password pair\r\n"
			}
		case !authed:
			reply = "-NOAUTH Authentication required.\r\n"
		case cmd == "PING":
			reply = "+PONG\r\n"
		default:
			reply = fmt.Sprintf(":%d\r\n", len(args)-1)
		}
		if _, err := rw.Write([]byte(reply)); err != nil {
			return err
		}
	}
}

// KafkaConfig says what the Kafka stand-in accepts.
type KafkaConfig struct {
	// Mechanism is "AWS_MSK_IAM", "SCRAM-SHA-256" or "SCRAM-SHA-512".
	Mechanism string
	// For SCRAM.
	Username, Password string
	// For IAM: the credentials the client must have signed with, the
	// broker's name and region.
	Credentials aws.Credentials
	Host        string
	Region      string
	// Lifetime is how long the broker says the log-in is good for.
	Lifetime time.Duration
}

type kafkaRequest struct {
	key, version int16
	correlation  int32
	body         []byte
}

func kafkaRead(r io.Reader) (*kafkaRequest, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 10 || n > 1<<20 {
		return nil, errors.New("kafka: request length")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	req := &kafkaRequest{key: int16(binary.BigEndian.Uint16(b)), version: int16(binary.BigEndian.Uint16(b[2:])), correlation: int32(binary.BigEndian.Uint32(b[4:]))}
	idLen := int(int16(binary.BigEndian.Uint16(b[8:])))
	if idLen < 0 {
		idLen = 0
	}
	if 10+idLen > len(b) {
		return nil, errors.New("kafka: client id")
	}
	req.body = b[10+idLen:]
	return req, nil
}

func kafkaWrite(w io.Writer, correlation int32, body []byte) error {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(body)+4))
	out = binary.BigEndian.AppendUint32(out, uint32(correlation))
	_, err := w.Write(append(out, body...))
	return err
}

// Kafka serves one connection: the SASL log-in, then every request is
// answered with a response that carries only the request's API key (two
// bytes), so that a test sees its request arrived after the log-in.
func Kafka(rw io.ReadWriter, cfg KafkaConfig) error {
	req, err := kafkaRead(rw)
	if err != nil {
		return err
	}
	if req.key != 17 || len(req.body) < 2 || string(req.body[2:]) != cfg.Mechanism {
		// Not the handshake, or another mechanism: error 33.
		kafkaWrite(rw, req.correlation, []byte{0, 33, 0, 0, 0, 0})
		return errors.New("kafka: expected the SASL handshake for " + cfg.Mechanism)
	}
	mech := binary.BigEndian.AppendUint16([]byte{0, 0, 0, 0, 0, 1}, uint16(len(cfg.Mechanism)))
	if err := kafkaWrite(rw, req.correlation, append(mech, cfg.Mechanism...)); err != nil {
		return err
	}
	// authenticate reads one SASL message; answer replies to it.
	var last *kafkaRequest
	authenticate := func() ([]byte, error) {
		req, err := kafkaRead(rw)
		if err != nil {
			return nil, err
		}
		if req.key != 36 || req.version != 1 || len(req.body) < 4 {
			return nil, errors.New("kafka: expected SaslAuthenticate version 1")
		}
		last = req
		return req.body[4:], nil
	}
	answer := func(code int16, text string, msg []byte) error {
		body := binary.BigEndian.AppendUint16(nil, uint16(code))
		if text == "" {
			body = append(body, 0xff, 0xff)
		} else {
			body = binary.BigEndian.AppendUint16(body, uint16(len(text)))
			body = append(body, text...)
		}
		body = binary.BigEndian.AppendUint32(body, uint32(len(msg)))
		body = append(body, msg...)
		body = binary.BigEndian.AppendUint64(body, uint64(cfg.Lifetime/time.Millisecond))
		return kafkaWrite(rw, last.correlation, body)
	}
	msg, err := authenticate()
	if err != nil {
		return err
	}
	switch cfg.Mechanism {
	case "AWS_MSK_IAM":
		if err := verifyIAM(msg, cfg); err != nil {
			answer(58, err.Error(), nil)
			return err
		}
		if err := answer(0, "", []byte(`{"version":"2020_10_22","request-id":"test"}`)); err != nil {
			return err
		}
	default:
		h := sha256.New
		if cfg.Mechanism == "SCRAM-SHA-512" {
			h = sha512.New
		}
		if !bytes.Contains(msg, []byte("n="+cfg.Username+",")) {
			answer(58, "unknown user", nil)
			return errors.New("kafka: unknown user")
		}
		final, err := scramServer(h, cfg.Password, msg, func(serverFirst []byte) ([]byte, error) {
			if err := answer(0, "", serverFirst); err != nil {
				return nil, err
			}
			return authenticate()
		})
		if err != nil {
			answer(58, err.Error(), nil)
			return err
		}
		if err := answer(0, "", final); err != nil {
			return err
		}
	}
	for {
		req, err := kafkaRead(rw)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if err := kafkaWrite(rw, req.correlation, binary.BigEndian.AppendUint16(nil, uint16(req.key))); err != nil {
			return err
		}
	}
}

// verifyIAM checks an AWS_MSK_IAM log-in message by making the same
// signature with the AWS SDK.
func verifyIAM(msg []byte, cfg KafkaConfig) error {
	var f map[string]string
	if err := json.Unmarshal(msg, &f); err != nil {
		return err
	}
	if f["version"] != "2020_10_22" || f["host"] != cfg.Host || f["action"] != "kafka-cluster:Connect" || f["user-agent"] == "" {
		return fmt.Errorf("kafka: IAM message %v", f)
	}
	when, err := time.Parse("20060102T150405Z", f["x-amz-date"])
	if err != nil {
		return err
	}
	if d := time.Since(when); d > 5*time.Minute || d < -5*time.Minute {
		return errors.New("kafka: IAM message from another time")
	}
	if f["x-amz-security-token"] != cfg.Credentials.SessionToken {
		return errors.New("kafka: session token")
	}
	q := url.Values{"Action": {"kafka-cluster:Connect"}, "X-Amz-Expires": {f["x-amz-expires"]}}
	req, _ := http.NewRequest("GET", "https://"+cfg.Host+"/?"+q.Encode(), nil)
	signed, _, err := v4.NewSigner().PresignHTTP(context.Background(), cfg.Credentials, req,
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "kafka-cluster", cfg.Region, when)
	if err != nil {
		return err
	}
	u, err := url.Parse(signed)
	if err != nil {
		return err
	}
	if want := u.Query().Get("X-Amz-Signature"); want == "" || want != f["x-amz-signature"] {
		return fmt.Errorf("kafka: IAM signature %s, the SDK makes %s", f["x-amz-signature"], want)
	}
	return nil
}

// VerifyAWS checks the signature of a request as an AWS endpoint would, by
// signing the request again with the AWS SDK and comparing. host is the
// name the request must be for.
func VerifyAWS(r *http.Request, body []byte, creds aws.Credentials, service, region, host string) error {
	got := r.Header.Get("Authorization")
	when, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		return fmt.Errorf("aws: date: %w", err)
	}
	if d := time.Since(when); d > 5*time.Minute || d < -5*time.Minute {
		return errors.New("aws: request from another time")
	}
	if r.Host != host {
		return fmt.Errorf("aws: request for %q, not %q", r.Host, host)
	}
	if r.Header.Get("X-Amz-Security-Token") != creds.SessionToken {
		return errors.New("aws: session token")
	}
	i := strings.Index(got, "SignedHeaders=")
	j := strings.Index(got, ", Signature=")
	if i < 0 || j < i {
		return fmt.Errorf("aws: authorization %q", got)
	}
	again, err := http.NewRequest(r.Method, "https://"+host+r.URL.RequestURI(), nil)
	if err != nil {
		return err
	}
	for _, name := range strings.Split(got[i+len("SignedHeaders="):j], ";") {
		if name != "host" {
			again.Header[http.CanonicalHeaderKey(name)] = r.Header.Values(name)
		}
	}
	sum := sha256.Sum256(body)
	signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = service == "s3" })
	if err := signer.SignHTTP(r.Context(), creds, again, hex.EncodeToString(sum[:]), service, region, when); err != nil {
		return err
	}
	if want := again.Header.Get("Authorization"); want != got {
		return fmt.Errorf("aws: signature differs from the SDK's:\n got %s\nwant %s", got, want)
	}
	return nil
}
