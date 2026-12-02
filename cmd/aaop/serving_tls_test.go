package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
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
		_, err = servingTLSConfig(ctx, dir)
		require.ErrorContains(t, err, "outside its validity period")

		firstCert, firstKey, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
		require.NoError(t, err)
		renewedCert, renewedKey, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
		require.NoError(t, err)

		project("initial", firstCert, firstKey)
		config, err := servingTLSConfig(ctx, dir)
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
