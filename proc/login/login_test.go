// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/ninjacato/tamago-ec2/proc/login"
	"github.com/ninjacato/tamago-ec2/proc/login/logintest"
)

// pair returns the client's end of a connection whose other end serve
// handles. done receives what serve returned.
func pair(serve func(rw io.ReadWriter) error) (net.Conn, chan error) {
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		err := serve(server)
		server.Close()
		done <- err
	}()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	return client, done
}

func startup(code uint32, params string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(8+len(params)))
	b = binary.BigEndian.AppendUint32(b, code)
	return append(b, params...)
}

func TestPostgres(t *testing.T) {
	users := map[string]string{"app": "db-secret"}
	serve := func(rw io.ReadWriter) error {
		if err := logintest.PostgresTLS(rw); err != nil {
			return err
		}
		return logintest.Postgres(rw, users)
	}
	c, done := pair(serve)
	p := &login.Postgres{User: "app", Database: "orders", Password: login.Static("db-secret")}
	if err := p.Before(c); err != nil {
		t.Fatal(err)
	}
	f, err := p.Login(c, "db.test")
	if err != nil {
		t.Fatal(err)
	}
	if f == nil || !f.Hold() || f.Done() {
		t.Fatal("the filter should hold the server's bytes until the service has started")
	}
	// The service's library: first a request for TLS, in two pieces,
	// then its start-up message together with the first query.
	ssl := startup(80877103, "")
	fwd, reply, err := f.Outbound(ssl[:3])
	if err != nil || len(fwd) != 0 || len(reply) != 0 {
		t.Fatalf("partial: %q %q %v", fwd, reply, err)
	}
	fwd, reply, err = f.Outbound(ssl[3:])
	if err != nil || len(fwd) != 0 || string(reply) != "N" || !f.Hold() {
		t.Fatalf("TLS request: %q %q %v", fwd, reply, err)
	}
	query := append([]byte{'Q', 0, 0, 0, 13}, "select 1\x00"...)
	fwd, reply, err = f.Outbound(append(startup(3<<16, "user\x00someone-else\x00database\x00other\x00\x00"), query...))
	if err != nil || !bytes.Equal(fwd, query) || !bytes.Equal(reply, []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}) {
		t.Fatalf("start-up: %q %q %v", fwd, reply, err)
	}
	if f.Hold() || !f.Done() {
		t.Fatal("the filter should be finished")
	}
	// The pipe has no buffer and the server is still sending.
	go c.Write(fwd)
	// What the service reads now: the server's parameters, its key,
	// "ready", and the answer, which names the user the kernel logged
	// in as.
	r := bufio.NewReader(c)
	var kinds []byte
	var answer string
	ready := 0
	for ready < 2 {
		kind, _ := r.ReadByte()
		var n uint32
		binary.Read(r, binary.BigEndian, &n)
		body := make([]byte, n-4)
		if _, err := io.ReadFull(r, body); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, kind)
		switch kind {
		case 'Z':
			ready++
		case 'D':
			answer = string(body[6:])
		}
	}
	if string(kinds) != "SSSKZTDCZ" || answer != "user=app database=orders query=select 1" {
		t.Fatalf("messages %q, answer %q", kinds, answer)
	}
	c.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Refusals.
	for name, p := range map[string]*login.Postgres{
		"wrong password": {User: "app", Password: login.Static("wrong")},
		"unknown user":   {User: "nobody", Password: login.Static("db-secret")},
		"no password":    {User: "app"},
	} {
		c, done := pair(serve)
		if err := p.Before(c); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Login(c, "db.test"); err == nil {
			t.Errorf("%s: logged in", name)
		}
		c.Close()
		<-done
	}
	// A server that claims the log-in is complete without proving that
	// it knows the password, after SCRAM was started.
	c, _ = pair(func(rw io.ReadWriter) error {
		logintest.PostgresTLS(rw)
		buf := make([]byte, 4096)
		rw.Read(buf)
		rw.Write([]byte("R\x00\x00\x00\x17\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00"))
		rw.Read(buf)
		rw.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0})
		return nil
	})
	p.Before(c)
	if _, err := p.Login(c, "db.test"); err == nil {
		t.Error("a server that skipped its proof was accepted")
	}
	c.Close()
	// A server that wants the password itself.
	c, _ = pair(func(rw io.ReadWriter) error {
		logintest.PostgresTLS(rw)
		buf := make([]byte, 4096)
		rw.Read(buf)
		rw.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3})
		rw.Read(buf)
		return nil
	})
	p.Before(c)
	if _, err := p.Login(c, "db.test"); err == nil {
		t.Error("the password was sent in the clear without permission")
	}
	c.Close()
	// A server without TLS.
	c, _ = pair(func(rw io.ReadWriter) error {
		buf := make([]byte, 8)
		io.ReadFull(rw, buf)
		rw.Write([]byte{'N'})
		return nil
	})
	if err := p.Before(c); err == nil {
		t.Error("a server without TLS was accepted")
	}
	c.Close()
}

func TestPostgresFront(t *testing.T) {
	newFront := func() login.Filter {
		c, _ := pair(func(rw io.ReadWriter) error {
			logintest.PostgresTLS(rw)
			return logintest.Postgres(rw, map[string]string{"app": "pw"})
		})
		p := &login.Postgres{User: "app", Password: login.Static("pw")}
		p.Before(c)
		f, err := p.Login(c, "db.test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return f
	}
	for name, msg := range map[string][]byte{
		"cancel request": append(startup(80877102, ""), 0, 0, 0, 1, 0, 0, 0, 2),
		"protocol 2":     startup(2<<16, ""),
		"huge":           {0x7f, 0xff, 0xff, 0xff, 0, 3, 0, 0},
		"tiny":           {0, 0, 0, 4, 0, 3, 0, 0},
		"query first":    append([]byte{'Q', 0, 0, 0, 13}, "select 1\x00"...),
	} {
		if _, _, err := newFront().Outbound(msg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Byte by byte.
	f := newFront()
	msg := startup(3<<16, "user\x00x\x00\x00")
	var reply []byte
	for i := range msg {
		fwd, r, err := f.Outbound(msg[i : i+1])
		if err != nil || len(fwd) != 0 {
			t.Fatal(err, fwd)
		}
		reply = append(reply, r...)
	}
	if len(reply) != 9 || !f.Done() {
		t.Fatalf("reply %q", reply)
	}
}

func TestRedis(t *testing.T) {
	for _, c := range []struct {
		user, password string
		ok             bool
	}{{"", "pw", true}, {"app", "pw", true}, {"app", "wrong", false}} {
		conn, done := pair(func(rw io.ReadWriter) error { return logintest.Redis(rw, c.user, "pw") })
		f, err := (&login.Redis{Username: c.user, Password: login.Static(c.password)}).Login(conn, "cache.test")
		if f != nil || (err == nil) != c.ok {
			t.Fatalf("%+v: %v", c, err)
		}
		if c.ok {
			conn.Write([]byte("*1\r\n$4\r\nPING\r\n"))
			line, _ := bufio.NewReader(conn).ReadString('\n')
			if line != "+PONG\r\n" {
				t.Fatalf("after the log-in: %q", line)
			}
		} else if !errors.Is(err, login.ErrRefused) {
			t.Fatalf("error %v", err)
		}
		conn.Close()
		<-done
	}
}

var testCreds = aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret/example+key", SessionToken: "session+token/with=signs"}

func kernelCreds() (login.Credentials, error) {
	return login.Credentials{AccessKeyID: testCreds.AccessKeyID, SecretAccessKey: testCreds.SecretAccessKey, SessionToken: testCreds.SessionToken}, nil
}

func TestKafka(t *testing.T) {
	const host = "b-2.cluster.abc123.c4.kafka.eu-central-1.amazonaws.com"
	for _, c := range []struct {
		name   string
		client login.Kafka
		server logintest.KafkaConfig
		ok     bool
	}{
		{"iam", login.Kafka{Mechanism: login.KafkaIAM, Credentials: kernelCreds},
			logintest.KafkaConfig{Mechanism: "AWS_MSK_IAM", Credentials: testCreds, Host: host, Region: "eu-central-1", Lifetime: time.Hour}, true},
		{"iam, other key", login.Kafka{Mechanism: login.KafkaIAM, Credentials: func() (login.Credentials, error) {
			return login.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "another", SessionToken: testCreds.SessionToken}, nil
		}}, logintest.KafkaConfig{Mechanism: "AWS_MSK_IAM", Credentials: testCreds, Host: host, Region: "eu-central-1"}, false},
		{"scram 512", login.Kafka{Mechanism: login.KafkaSCRAM512, Username: "app", Password: login.Static("pw")},
			logintest.KafkaConfig{Mechanism: "SCRAM-SHA-512", Username: "app", Password: "pw"}, true},
		{"scram 256", login.Kafka{Mechanism: login.KafkaSCRAM256, Username: "app", Password: login.Static("pw")},
			logintest.KafkaConfig{Mechanism: "SCRAM-SHA-256", Username: "app", Password: "pw"}, true},
		{"scram, wrong password", login.Kafka{Mechanism: login.KafkaSCRAM512, Username: "app", Password: login.Static("no")},
			logintest.KafkaConfig{Mechanism: "SCRAM-SHA-512", Username: "app", Password: "pw"}, false},
		{"mechanism not offered", login.Kafka{Mechanism: login.KafkaSCRAM512, Username: "app", Password: login.Static("pw")},
			logintest.KafkaConfig{Mechanism: "AWS_MSK_IAM", Credentials: testCreds, Host: host, Region: "eu-central-1"}, false},
	} {
		conn, done := pair(func(rw io.ReadWriter) error { return logintest.Kafka(rw, c.server) })
		lifetime := time.Duration(-1)
		c.client.SessionLifetime = func(_ string, d time.Duration) { lifetime = d }
		f, err := c.client.Login(conn, host)
		if f != nil || (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.ok {
			if lifetime != c.server.Lifetime {
				t.Errorf("%s: lifetime %v", c.name, lifetime)
			}
			// The service's first request, ApiVersions (key 18).
			conn.Write([]byte{0, 0, 0, 10, 0, 18, 0, 0, 0, 0, 0, 7, 0xff, 0xff})
			resp := make([]byte, 10)
			if _, err := io.ReadFull(conn, resp); err != nil || !bytes.Equal(resp, []byte{0, 0, 0, 6, 0, 0, 0, 7, 0, 18}) {
				t.Fatalf("%s: after the log-in: %v %v", c.name, resp, err)
			}
		}
		conn.Close()
		<-done
	}
}

// signed passes raw through a new AWS filter and returns what it forwards.
func signed(t *testing.T, a *login.AWS, host string, pieces ...string) ([]byte, error) {
	a.Region, a.Credentials = "eu-central-1", kernelCreds
	f, err := a.Login(nil, host)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for _, p := range pieces {
		fwd, reply, err := f.Outbound([]byte(p))
		if err != nil {
			return nil, err
		}
		if len(reply) != 0 {
			t.Fatal("unexpected reply")
		}
		out = append(out, fwd...)
	}
	return out, nil
}

func verifyAll(t *testing.T, out []byte, service, host string, want int) {
	t.Helper()
	r := bufio.NewReader(bytes.NewReader(out))
	for i := 0; i < want; i++ {
		req, err := http.ReadRequest(r)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(req.Body)
		if err := logintest.VerifyAWS(req, body, testCreds, service, "eu-central-1", host); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, err := r.Peek(1); err != io.EOF {
		t.Fatalf("more than %d requests came out", want)
	}
}

func TestAWS(t *testing.T) {
	const sqsHost = "sqs.eu-central-1.amazonaws.com"
	body := `{"QueueUrl":"https://sqs.eu-central-1.amazonaws.com/123456789012/q","MessageBody":"hi"}`
	post := fmt.Sprintf("POST / HTTP/1.1\r\nHost: wrong.example:443\r\nUser-Agent: test\r\nContent-Type: application/x-amz-json-1.0\r\n"+
		"X-Amz-Target: AmazonSQS.SendMessage\r\nAuthorization: AWS4-HMAC-SHA256 forged\r\nX-Amz-Date: 19700101T000000Z\r\n"+
		"X-Amz-Security-Token: forged\r\nContent-Length: %d\r\n\r\n%s", len(body), body)

	// One request; what the service put in the kernel's headers is gone.
	out, err := signed(t, &login.AWS{Service: "sqs"}, sqsHost, post)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("forged")) || bytes.Contains(out, []byte("wrong.example")) || bytes.Contains(out, []byte("19700101")) {
		t.Fatalf("the service's headers passed:\n%s", out)
	}
	verifyAll(t, out, "sqs", sqsHost, 1)

	// Two requests in odd pieces, and a GET without a body between.
	get := "GET /123456789012/q?Action=GetQueueAttributes&AttributeName.1=All&Version=2012-11-05 HTTP/1.1\r\nhost: x\r\n\r\n"
	all := post + get + post
	var pieces []string
	for i := 0; i < len(all); i += 37 {
		pieces = append(pieces, all[i:min(i+37, len(all))])
	}
	out, err = signed(t, &login.AWS{Service: "sqs"}, sqsHost, pieces...)
	if err != nil {
		t.Fatal(err)
	}
	verifyAll(t, out, "sqs", sqsHost, 3)

	// S3: paths that need care, query parameters, a body.
	const s3Host = "s3.eu-central-1.amazonaws.com"
	put := "PUT /bucket/dir/with%20space/%C3%BCn%C3%AF%2Bcode%3D%26.txt?tagging=a%3Db&x-id=PutObject HTTP/1.1\r\nContent-Type: text/plain\r\n" +
		"x-amz-meta-note:  two  words \r\nx-amz-acl: private\r\nContent-Length: 5\r\n\r\nhello"
	list := "GET /bucket?list-type=2&prefix=a+b%2F%C3%BC&delimiter=%2F HTTP/1.1\r\n\r\n"
	out, err = signed(t, &login.AWS{Service: "s3"}, s3Host, put, list)
	if err != nil {
		t.Fatal(err)
	}
	verifyAll(t, out, "s3", s3Host, 2)

	// The rule of the configuration.
	allow := func(r *login.Request) bool {
		return r.Method == "POST" && r.Path == "/" && r.Target == "AmazonSQS.SendMessage" && strings.Contains(string(r.Body), `/q"`)
	}
	if _, err := signed(t, &login.AWS{Service: "sqs", Allow: allow}, sqsHost, post); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(post, "SendMessage", "DeleteQueue", 1)
	if _, err := signed(t, &login.AWS{Service: "sqs", Allow: allow}, sqsHost, other); !errors.Is(err, login.ErrDenied) {
		t.Fatalf("a request the rule refuses: %v", err)
	}

	// What would let the service and the endpoint disagree about where a
	// request ends, or is not HTTP/1.1.
	for name, raw := range map[string]string{
		"chunked":            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"two lengths":        "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
		"signed length":      "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\na",
		"expect":             "POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\na",
		"upgrade":            "GET / HTTP/1.1\r\nUpgrade: h2c\r\n\r\n",
		"folded header":      "GET / HTTP/1.1\r\nX-A: b\r\n c\r\n\r\n",
		"space before colon": "GET / HTTP/1.1\r\nContent-Length : 5\r\n\r\n",
		"bare newline":       "GET / HTTP/1.1\r\nX-A: b\nContent-Length: 5\r\n\r\n",
		"HTTP/1.0":           "GET / HTTP/1.0\r\n\r\n",
		"HTTP/2 preface":     "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"absolute target":    "GET http://other/ HTTP/1.1\r\n\r\n",
		"space in target":    "GET /a b HTTP/1.1\r\n\r\n",
		"too large":          "POST / HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n",
		"endless head":       "GET / HTTP/1.1\r\n" + strings.Repeat("X-A: b\r\n", 3000),
	} {
		if out, err := signed(t, &login.AWS{Service: "sqs"}, sqsHost, raw); err == nil {
			t.Errorf("%s: accepted, %d bytes passed on", name, len(out))
		}
	}
}
