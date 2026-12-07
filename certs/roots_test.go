package certs

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBundleURL(t *testing.T) {
	url, err := bundleURL("eu-central-1")
	if err != nil || url != "https://truststore.pki.rds.amazonaws.com/eu-central-1/eu-central-1-bundle.pem" {
		t.Fatalf("unexpected bundle URL %q, err %v", url, err)
	}
	for _, region := range []string{"", "../global", "example.org/a"} {
		if _, err := bundleURL(region); err == nil {
			t.Errorf("accepted invalid region %q", region)
		}
	}
}

func TestFetchRoots(t *testing.T) {
	// Simulate the truststore over authenticated HTTPS without AWS access.
	var body string
	var status int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	// httptest's server certificate is itself a CA. Issue a leaf with
	// the same public key to exercise rejection of non-root certificates.
	issuer := server.Certificate()
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2)}, issuer, issuer.PublicKey, server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	root := string(amazonRootPEM)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"bundle", http.StatusOK, root + "\n" + root, 2},
		{"redirect", http.StatusMovedPermanently, root, 0},
		{"unavailable", http.StatusServiceUnavailable, root, 0},
		{"empty", http.StatusOK, "", 0},
		{"partial", http.StatusOK, root + "-----BEGIN CERTIFICATE-----", 0},
		{"damaged first block", http.StatusOK, "-----BEGIN CERTIFICATE-----\nx\n" + root, 0},
		{"trailing garbage", http.StatusOK, root + "garbage", 0},
		{"server leaf", http.StatusOK, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})), 0},
		{"too large", http.StatusOK, root + strings.Repeat(" ", maxBundleSize), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, status = tc.body, tc.status
			certs, err := fetchRoots(context.Background(), server.Client(), server.URL)
			if (err == nil) != (tc.want > 0) || len(certs) != tc.want {
				t.Errorf("got %d certificates, err %v", len(certs), err)
			}
		})
	}
}
