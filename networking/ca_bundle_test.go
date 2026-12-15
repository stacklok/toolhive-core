// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHttpClientBuilder_WithAppendSystemRoots(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		want bool
	}{
		{name: "enable", want: true},
		{name: "disable", want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := NewHttpClientBuilder().WithAppendSystemRoots(!tt.want)
			require.Same(t, builder, builder.WithAppendSystemRoots(tt.want))
			require.Equal(t, tt.want, builder.appendSystemRoots)
		})
	}
}

func TestHttpClientBuilder_Build_CABundle(t *testing.T) {
	t.Parallel()

	privateCA := newTestCA(t, "private CA")
	systemCA := newTestCA(t, "system CA")
	privateServer := newCABundleTLSServer(t, privateCA)
	systemServer := newCABundleTLSServer(t, systemCA)
	bundlePath := writeTestCABundle(t, privateCA.pem())

	for _, tt := range []struct {
		name          string
		url           string
		appendRoots   bool
		wantUnknownCA bool
	}{
		{name: "append trusts private CA", url: privateServer.URL, appendRoots: true},
		{name: "append trusts system CA", url: systemServer.URL, appendRoots: true},
		{name: "default replace trusts private CA", url: privateServer.URL},
		{name: "default replace rejects system CA", url: systemServer.URL, wantUnknownCA: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := NewHttpClientBuilder().
				WithEnvReader(mapEnv{}).
				WithPrivateIPs(true).
				WithCABundle(bundlePath)
			if tt.appendRoots {
				builder.WithAppendSystemRoots(true)
			}
			client, err := builder.build(net.DefaultResolver.LookupIPAddr, systemCA.systemPool)
			require.NoError(t, err)
			t.Cleanup(client.CloseIdleConnections)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.url, nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			if resp != nil {
				defer resp.Body.Close()
			}
			if tt.wantUnknownCA {
				var unknownCA x509.UnknownAuthorityError
				require.ErrorAs(t, err, &unknownCA)
				return
			}
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
		})
	}
}

func TestHttpClientBuilder_Build_CABundle_SystemPoolFailure(t *testing.T) {
	t.Parallel()

	bundlePath := writeTestCABundle(t, newTestCA(t, "private CA").pem())
	errSystemPool := errors.New("system pool unavailable")
	for _, tt := range []struct {
		name    string
		poolErr error
	}{
		{name: "loader returns an error", poolErr: errSystemPool},
		{name: "loader returns a nil pool"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, err := NewHttpClientBuilder().
				WithEnvReader(mapEnv{}).
				WithCABundle(bundlePath).
				WithAppendSystemRoots(true).
				build(net.DefaultResolver.LookupIPAddr, func() (*x509.CertPool, error) {
					return nil, tt.poolErr
				})
			require.Nil(t, client)
			if tt.poolErr != nil {
				require.ErrorIs(t, err, tt.poolErr)
			} else {
				require.ErrorContains(t, err, "system CA certificate pool: pool is nil")
			}
		})
	}
}

func TestHttpClientBuilder_Build_CABundle_Invalid(t *testing.T) {
	t.Parallel()

	systemCA := newTestCA(t, "system CA")
	const invalidPEM = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
	for _, tt := range []struct {
		name        string
		bundle      string
		appendRoots bool
	}{
		{name: "empty bundle in replace mode"},
		{name: "empty bundle in append mode", appendRoots: true},
		{name: "unparseable PEM in replace mode", bundle: invalidPEM},
		{name: "unparseable PEM in append mode", bundle: invalidPEM, appendRoots: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			bundlePath := writeTestCABundle(t, []byte(tt.bundle))
			client, err := NewHttpClientBuilder().
				WithEnvReader(mapEnv{}).
				WithCABundle(bundlePath).
				WithAppendSystemRoots(tt.appendRoots).
				build(net.DefaultResolver.LookupIPAddr, systemCA.systemPool)
			require.ErrorContains(t, err, "failed to parse CA certificate bundle")
			require.Nil(t, client)
		})
	}
}

func TestHttpClientBuilder_Build_CABundle_AppendWithoutBundle(t *testing.T) {
	t.Parallel()

	calls := 0
	client, err := NewHttpClientBuilder().
		WithEnvReader(mapEnv{}).
		WithAppendSystemRoots(true).
		build(net.DefaultResolver.LookupIPAddr, func() (*x509.CertPool, error) {
			calls++
			return nil, errors.New("system pool loader must not be called without a bundle")
		})
	require.Zero(t, calls)
	require.NoError(t, err)
	transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
	require.Nil(t, transport.TLSClientConfig)
}

func newCABundleTLSServer(t *testing.T, ca *testCA) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	host, _, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, host)},
		MinVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	return server
}

func writeTestCABundle(t *testing.T, bundle []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, bundle, 0o600))
	return path
}
