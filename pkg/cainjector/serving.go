package cainjector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"k8s.io/client-go/dynamic"
)

// ServingTrust coordinates serving certificate activation for one pod.
// The certificate reload loop calls Prepare serially, before swapping the pair.
type ServingTrust struct {
	Client     dynamic.Interface
	BundlePath string
	activeRoot *x509.CertPool
}

// Prepare publishes trust for the candidate before its first TLS handshake.
func (s *ServingTrust) Prepare(ctx context.Context, pair *tls.Certificate) error {
	opts := x509.VerifyOptions{Intermediates: x509.NewCertPool()}
	for _, der := range pair.Certificate[1:] {
		intermediate, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("invalid serving certificate chain: %w", err)
		}
		opts.Intermediates.AddCert(intermediate)
	}
	if s.activeRoot != nil {
		opts.Roots = s.activeRoot
		if _, err := pair.Leaf.Verify(opts); err == nil {
			return nil
		}
	}

	ctx, cancel := context.WithTimeout(ctx, caBundleUpdateTimeout)
	defer cancel()
	encoded, _, err := reconcileBundle(ctx, s.Client, s.BundlePath)
	if err != nil {
		return err
	}
	bundle, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	opts.Roots = x509.NewCertPool()
	if !opts.Roots.AppendCertsFromPEM(bundle) {
		return errors.New("published CA bundle contains no certificates")
	}
	// Another replica may have just published the CA. A no-op write does not
	// mean Gatekeeper has observed it yet.
	if err := waitForPropagation(ctx); err != nil {
		return err
	}
	chains, err := pair.Leaf.Verify(opts)
	if err != nil {
		return fmt.Errorf("serving certificate does not verify against published CA bundle: %w", err)
	}
	chain := chains[0]
	s.activeRoot = x509.NewCertPool()
	s.activeRoot.AddCert(chain[len(chain)-1])
	return nil
}
