// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AWS signs the requests a service sends to one AWS endpoint. The service
// speaks HTTP/1.1 on the connection and sends its requests without
// credentials; the kernel reads each request, adds the signature
// (Signature Version 4) and passes it on. The responses pass unchanged.
// The service never sees a credential or a signature.
//
// A signature covers the whole request, so the kernel has to hold a
// request until its last byte has come: requests have a size limit, and
// their length must be stated (Content-Length), not sent in chunks.
//
// The credentials are usually those of the instance's role, which is also
// what the kernel itself uses. Whatever that role may do at the endpoint
// named here, the service can do too, unless Allow narrows it.
type AWS struct {
	// Service and Region are the names in the signature, such as "sqs"
	// and "eu-central-1".
	Service string
	Region  string
	// Endpoint is the endpoint's host name, for the Host header and the
	// signature. Empty means the name the service connected to; set it
	// when the service knows the endpoint by another name, so that it
	// need not know the region.
	Endpoint string
	// Credentials returns the credentials to sign with.
	Credentials CredentialsFunc
	// MaxBody is the largest request body in bytes. Zero means 1 MiB.
	MaxBody int
	// Allow decides about each request. Nil allows every request. The
	// request is only valid during the call.
	Allow func(r *Request) bool
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// Request is a request of the service as Allow sees it.
type Request struct {
	Method string
	// Path and Query are as the service sent them, still encoded.
	Path  string
	Query string
	// Target is the X-Amz-Target header: the operation, for the
	// services that are called with POST to "/".
	Target string
	Body   []byte

	headers []header
}

type header struct{ name, value string }

// Header returns a header of the request; the name in lower case.
func (r *Request) Header(name string) string {
	for _, h := range r.headers {
		if h.name == name {
			return h.value
		}
	}
	return ""
}

const (
	awsMaxHead        = 16 << 10
	awsDefaultMaxBody = 1 << 20
)

func (*AWS) Before(io.ReadWriter) error { return nil }

// Login does nothing on the connection: each request is signed by itself.
func (a *AWS) Login(rw io.ReadWriter, host string) (Filter, error) {
	if a.Service == "" || a.Region == "" || a.Credentials == nil {
		return nil, errors.New("login: AWS signing needs a service, a region and credentials")
	}
	if a.Endpoint != "" {
		host = a.Endpoint
	}
	return &awsFilter{cfg: a, host: host}, nil
}

type awsFilter struct {
	cfg  *AWS
	host string
	buf  []byte
	out  []byte
}

func (*awsFilter) Hold() bool { return false }
func (*awsFilter) Done() bool { return false }

func (f *awsFilter) Outbound(p []byte) (forward, reply []byte, err error) {
	f.buf = append(f.buf, p...)
	f.out = f.out[:0]
	for {
		n, err := f.one()
		if err != nil {
			return nil, nil, err
		}
		if n == 0 {
			break
		}
		f.buf = f.buf[:copy(f.buf, f.buf[n:])]
	}
	return f.out, nil, nil
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

func visible(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// one signs the first request in buf if it is complete, appends it to out
// and returns its length. It returns 0 when more bytes are needed.
func (f *awsFilter) one() (int, error) {
	end := bytes.Index(f.buf, []byte("\r\n\r\n"))
	if end < 0 {
		if len(f.buf) > awsMaxHead {
			return 0, fmt.Errorf("%w: request head of more than %d bytes", ErrProtocol, awsMaxHead)
		}
		return 0, nil
	}
	if end > awsMaxHead {
		return 0, fmt.Errorf("%w: request head of more than %d bytes", ErrProtocol, awsMaxHead)
	}
	lines := strings.Split(string(f.buf[:end]), "\r\n")
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || parts[2] != "HTTP/1.1" || !token(parts[0]) {
		return 0, fmt.Errorf("%w: not an HTTP/1.1 request", ErrProtocol)
	}
	req := Request{Method: parts[0]}
	req.Path, req.Query, _ = strings.Cut(parts[1], "?")
	if !strings.HasPrefix(req.Path, "/") || !visible(parts[1]) || strings.Contains(parts[1], "#") {
		return 0, fmt.Errorf("%w: request target", ErrProtocol)
	}
	length := 0
	sawLength := false
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !token(name) {
			return 0, fmt.Errorf("%w: header line", ErrProtocol)
		}
		name = strings.ToLower(name)
		value = strings.Trim(value, " \t")
		for i := 0; i < len(value); i++ {
			if c := value[i]; c < ' ' && c != '\t' || c == 0x7f {
				return 0, fmt.Errorf("%w: header value", ErrProtocol)
			}
		}
		switch name {
		case "content-length":
			n, err := strconv.ParseUint(value, 10, 31)
			if err != nil || sawLength {
				return 0, fmt.Errorf("%w: Content-Length", ErrProtocol)
			}
			length, sawLength = int(n), true
		case "transfer-encoding", "expect", "upgrade", "trailer":
			// Each would change where the request ends.
			return 0, fmt.Errorf("%w: header %s is not supported", ErrProtocol, name)
		case "host", "authorization", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256":
			// The kernel's own.
			continue
		case "x-amz-target":
			req.Target = value
		}
		req.headers = append(req.headers, header{name, value})
	}
	max := f.cfg.MaxBody
	if max <= 0 {
		max = awsDefaultMaxBody
	}
	if length > max {
		return 0, fmt.Errorf("%w: request body of %d bytes, the limit is %d", ErrProtocol, length, max)
	}
	total := end + 4 + length
	if len(f.buf) < total {
		return 0, nil
	}
	req.Body = f.buf[end+4 : total]
	if f.cfg.Allow != nil && !f.cfg.Allow(&req) {
		return 0, fmt.Errorf("%w: %s %s %s", ErrDenied, req.Method, req.Path, req.Target)
	}
	if err := f.sign(&req, parts[1]); err != nil {
		return 0, err
	}
	return total, nil
}

// sign appends the signed request to out.
func (f *awsFilter) sign(req *Request, target string) error {
	creds, err := f.cfg.Credentials()
	if err != nil {
		return err
	}
	now := time.Now
	if f.cfg.Now != nil {
		now = f.cfg.Now
	}
	timestamp := now().UTC().Format(sigTime)
	date := timestamp[:8]
	bodyHash := hexSHA256(req.Body)

	// The headers the signature covers: the kernel's, and of the
	// service's those that say what the request means.
	signed := []header{{"host", f.host}, {"x-amz-date", timestamp}}
	if creds.SessionToken != "" {
		signed = append(signed, header{"x-amz-security-token", creds.SessionToken})
	}
	s3 := f.cfg.Service == "s3"
	if s3 {
		signed = append(signed, header{"x-amz-content-sha256", bodyHash})
	}
	kernels := len(signed)
	for _, h := range req.headers {
		if strings.HasPrefix(h.name, "x-amz-") || h.name == "content-type" || h.name == "content-md5" {
			if i := indexHeader(signed[kernels:], h.name); i >= 0 {
				signed[kernels+i].value += "," + h.value
			} else {
				signed = append(signed, h)
			}
		}
	}
	sort.Slice(signed, func(i, j int) bool { return signed[i].name < signed[j].name })
	var canonical strings.Builder
	canonical.WriteString(req.Method + "\n")
	// S3 takes the path as it is. Every other service encodes it once
	// more.
	if s3 {
		canonical.WriteString(req.Path)
	} else {
		canonical.WriteString(uriEncode(req.Path, false))
	}
	query, err := url.ParseQuery(req.Query)
	if err != nil {
		return fmt.Errorf("%w: query", ErrProtocol)
	}
	canonical.WriteString("\n" + canonicalQuery(query) + "\n")
	names := make([]string, len(signed))
	for i, h := range signed {
		canonical.WriteString(h.name + ":" + strings.Join(strings.Fields(h.value), " ") + "\n")
		names[i] = h.name
	}
	list := strings.Join(names, ";")
	canonical.WriteString("\n" + list + "\n" + bodyHash)
	sig := signature(creds.SecretAccessKey, date, f.cfg.Region, f.cfg.Service, timestamp, canonical.String())

	f.out = append(f.out, req.Method+" "+target+" HTTP/1.1\r\n"...)
	put := func(name, value string) { f.out = append(f.out, name+": "+value+"\r\n"...) }
	put("Host", f.host)
	put("X-Amz-Date", timestamp)
	if creds.SessionToken != "" {
		put("X-Amz-Security-Token", creds.SessionToken)
	}
	if s3 {
		put("X-Amz-Content-Sha256", bodyHash)
	}
	put("Authorization", sigAlgorithm+" Credential="+creds.AccessKeyID+"/"+date+"/"+f.cfg.Region+"/"+f.cfg.Service+
		"/aws4_request, SignedHeaders="+list+", Signature="+sig)
	for _, h := range req.headers {
		put(h.name, h.value)
	}
	f.out = append(f.out, "\r\n"...)
	f.out = append(f.out, req.Body...)
	return nil
}

func indexHeader(hs []header, name string) int {
	for i, h := range hs {
		if h.name == name {
			return i
		}
	}
	return -1
}
