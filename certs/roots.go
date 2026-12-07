// Package certs configures the guest's default TLS trust roots.
package certs

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

//go:embed amazon-root-ca-1.pem
var amazonRootPEM []byte

func amazonRoots() (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(amazonRootPEM) {
		return nil, fmt.Errorf("invalid embedded Amazon Root CA 1")
	}
	return roots, nil
}

// InstallFallbackRoots installs just the embedded Amazon root for callers
// that initialize TLS themselves. Bootstrap uses InstallRegionalRoots.
func InstallFallbackRoots() error {
	roots, err := amazonRoots()
	if err == nil {
		x509.SetFallbackRoots(roots)
	}
	return err
}

var regionName = regexp.MustCompile(`^[a-z]+(-[a-z]+)+-[0-9]+$`)

func bundleURL(region string) (string, error) {
	if !regionName.MatchString(region) {
		return "", fmt.Errorf("invalid EC2 region %q", region)
	}
	base := "https://truststore.pki.rds.amazonaws.com"
	switch {
	case strings.HasPrefix(region, "us-gov-"):
		base = "https://truststore.pki.us-gov-west-1.rds.amazonaws.com"
	case strings.HasPrefix(region, "cn-"):
		base = "https://rds-truststore.s3.cn-north-1.amazonaws.com.cn"
	case region == "eusc-de-east-1":
		base = "https://s3.eusc-de-east-1.amazonaws.eu/rds-truststore"
	}
	return fmt.Sprintf("%s/%s/%s-bundle.pem", base, region, region), nil
}

// InstallRegionalRoots downloads the regional RDS roots using the embedded
// Amazon root, then installs both in the default fallback pool. Call once.
func InstallRegionalRoots(ctx context.Context, region string) (int, error) {
	url, err := bundleURL(region)
	if err != nil {
		return 0, err
	}
	roots, err := amazonRoots()
	if err != nil {
		return 0, err
	}
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		var certs []*x509.Certificate
		certs, err = fetchRoots(ctx, client, url)
		if err == nil {
			combined := roots.Clone()
			for _, cert := range certs {
				combined.AddCert(cert)
			}
			x509.SetFallbackRoots(combined)
			return len(certs), nil
		}
	}
	return 0, fmt.Errorf("fetch %s: %w", url, err)
}

const maxBundleSize = 256 << 10

func fetchRoots(ctx context.Context, client *http.Client, url string) ([]*x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBundleSize {
		return nil, fmt.Errorf("RDS bundle exceeds %d bytes", maxBundleSize)
	}
	return parseRoots(data)
}

func parseRoots(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for data = bytes.TrimSpace(data); len(data) > 0; data = bytes.TrimSpace(data) {
		// Decode one complete block at a time so pem.Decode cannot skip
		// over damaged input and silently accept only part of the bundle.
		blockData, rest, ok := bytes.Cut(data, []byte("-----END CERTIFICATE-----"))
		if !ok || !bytes.HasPrefix(blockData, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(blockData, []byte("-----BEGIN ")) != 1 {
			return nil, fmt.Errorf("malformed RDS certificate bundle")
		}
		block, _ := pem.Decode(data[:len(data)-len(rest)])
		if block == nil {
			return nil, fmt.Errorf("invalid PEM certificate in RDS bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse RDS certificate: %w", err)
		}
		if !cert.IsCA || !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
			return nil, fmt.Errorf("RDS certificate %q is not a self-signed root CA", cert.Subject)
		}
		certs = append(certs, cert)
		data = rest
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("empty RDS certificate bundle")
	}
	return certs, nil
}
