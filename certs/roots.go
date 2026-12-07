// Package certs provides the public trust anchors bundled with the guest.
package certs

import (
	"crypto/x509"
	"embed"
	"fmt"
)

//go:embed amazon-root-ca-1.pem
var bundles embed.FS

// InstallFallbackRoots configures Go TLS clients that use the default roots.
// The guest bootstrap calls it once during startup.
func InstallFallbackRoots() error {
	roots := x509.NewCertPool()
	entries, err := bundles.ReadDir(".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		pem, err := bundles.ReadFile(entry.Name())
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("no CA certificates in %s", entry.Name())
		}
	}
	x509.SetFallbackRoots(roots)
	return nil
}
