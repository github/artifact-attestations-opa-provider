package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/github/artifact-attestations-opa-provider/pkg/cainjector"
	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/externaldata/v1beta1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/cert"
)

func TestServingTLSConfigRotatesWithSecret(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dir := t.TempDir()
		for _, name := range []string{certName, keyName} {
			require.NoError(t, os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)))
		}
		project := func(revision string, certPEM, keyPEM []byte) {
			t.Helper()
			revisionDir := filepath.Join(dir, revision)
			require.NoError(t, os.Mkdir(revisionDir, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(revisionDir, certName), certPEM, 0600))
			require.NoError(t, os.WriteFile(filepath.Join(revisionDir, keyName), keyPEM, 0600))
			next := filepath.Join(dir, "..data_tmp")
			require.NoError(t, os.Symlink(revision, next))
			require.NoError(t, os.Rename(next, filepath.Join(dir, "..data")))
		}

		expiredCert, expiredKey, err := cert.GenerateSelfSignedCertKeyWithOptions(
			cert.SelfSignedCertKeyOptions{Host: "127.0.0.1", MaxAge: 24 * time.Hour})
		require.NoError(t, err)
		time.Sleep(25 * time.Hour)
		project("expired", expiredCert, expiredKey)
		_, err = servingTLSConfig(ctx, dir, nil)
		require.ErrorContains(t, err, "outside its validity period")

		firstCert, firstKey, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
		require.NoError(t, err)
		renewedCert, renewedKey, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
		require.NoError(t, err)

		project("initial", firstCert, firstKey)
		config, err := servingTLSConfig(ctx, dir, nil)
		require.NoError(t, err)
		requireServedCertificate(t, config, firstCert)

		project("mismatched-key", renewedCert, firstKey)
		time.Sleep(servingCertRefreshInterval)
		synctest.Wait()
		requireServedCertificate(t, config, firstCert)

		project("renewed", renewedCert, renewedKey)
		time.Sleep(servingCertRefreshInterval)
		synctest.Wait()
		requireServedCertificate(t, config, renewedCert)
	})
}

func TestServingCertificateWaitsForPublishedTrust(t *testing.T) {
	for _, mode := range []string{"publish on retry", "already published by peer"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				dir := t.TempDir()
				caPath := filepath.Join(dir, "ca.crt")
				rotate := func() ([]byte, []byte) {
					t.Helper()
					chain, key, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
					require.NoError(t, err)
					_, ca := pem.Decode(chain)
					require.NotEmpty(t, ca)
					require.NoError(t, os.WriteFile(filepath.Join(dir, certName), chain, 0600))
					require.NoError(t, os.WriteFile(filepath.Join(dir, keyName), key, 0600))
					require.NoError(t, os.WriteFile(caPath, ca, 0600))
					return chain, ca
				}
				first, oldCA := rotate()
				scheme := runtime.NewScheme()
				require.NoError(t, v1beta1.AddToScheme(scheme))
				client := fake.NewSimpleDynamicClient(scheme, &v1beta1.Provider{
					ObjectMeta: metav1.ObjectMeta{Name: "artifact-attestations-opa-provider"},
					Spec:       v1beta1.ProviderSpec{CABundle: base64.StdEncoding.EncodeToString(oldCA)},
				})
				var reject atomic.Bool
				client.PrependReactor("update", "providers", func(k8stesting.Action) (bool, runtime.Object, error) {
					if reject.Load() {
						return true, nil, errors.New("publication failed")
					}
					return false, nil, nil
				})
				trust := &cainjector.ServingTrust{Client: client, BundlePath: caPath}
				config, err := servingTLSConfig(ctx, dir, trust)
				require.NoError(t, err)
				renewed, _ := rotate()
				nextCheck := time.Now().Add(servingCertRefreshInterval)
				if mode == "already published by peer" {
					require.NoError(t, cainjector.UpdateCABundle(ctx, client, caPath))
				} else {
					reject.Store(true)
					time.Sleep(servingCertRefreshInterval)
					synctest.Wait()
					requireServedCertificate(t, config, first)
					reject.Store(false)
					nextCheck = nextCheck.Add(servingCertRefreshInterval)
				}
				time.Sleep(time.Until(nextCheck) + 9*time.Second)
				synctest.Wait()
				requireServedCertificate(t, config, first)
				time.Sleep(time.Second)
				synctest.Wait()
				requireServedCertificate(t, config, renewed)
			})
		})
	}
}

func requireServedCertificate(t *testing.T, config *tls.Config, wantPEM []byte) {
	t.Helper()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	result := make(chan error, 1)
	go func() { result <- tls.Server(server, config).HandshakeContext(t.Context()) }()

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(wantPEM))
	conn := tls.Client(client, &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: "127.0.0.1",
	})
	require.NoError(t, conn.HandshakeContext(t.Context()))
	require.NoError(t, <-result)
	want, _ := pem.Decode(wantPEM)
	require.Equal(t, want.Bytes, conn.ConnectionState().PeerCertificates[0].Raw)
}
