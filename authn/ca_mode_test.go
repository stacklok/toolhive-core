// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/networking"
)

func TestCACertModeValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		mode         CACertMode
		setPath      bool
		customClient bool
		wantErr      string
	}{
		{"append requires a path", CACertsAppend, false, false, "ca_cert_mode CACertsAppend requires ca_cert_path"},
		{"append with custom HTTP client requires a path", CACertsAppend, false, true, "ca_cert_mode CACertsAppend requires ca_cert_path"},
		{"unknown mode without a path", CACertMode(99), false, false, "ca_cert_mode is not a known mode: 99"},
		{"unknown mode with a path", CACertMode(99), true, false, "ca_cert_mode is not a known mode: 99"},
		{"replace without a path", CACertsReplace, false, false, ""},
		{"append with a missing file", CACertsAppend, true, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := validConfig()
			cfg.CACertMode = tt.mode
			if tt.setPath {
				cfg.CACertPath = filepath.Join(t.TempDir(), "missing-ca.pem")
			}
			if tt.customClient {
				cfg.HTTPClient = &http.Client{}
			}

			_, err := ValidateConfig(cfg)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				_, err = NewValidator(t.Context(), cfg)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			if tt.setPath {
				_, err = NewValidator(t.Context(), cfg)
				require.ErrorIs(t, err, fs.ErrNotExist)
			}
		})
	}
}

func TestCACertModeValidatorTLSDiscovery(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "ca-mode")
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(key.jwk))
	jwks, err := json.Marshal(set)
	require.NoError(t, err)

	const jwksPath = "/jwks.json"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == jwksPath {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwks)
			return
		}
		issuer := "https://" + r.Host
		serveDiscovery(issuer, issuer+jwksPath, nil)(w, r)
	}))
	t.Cleanup(srv.Close)
	pemPath, privateOnlyPool, appendPool := writeTestServerCA(t, srv)

	tests := []struct {
		name     string
		mode     CACertMode
		wantPool *x509.CertPool
	}{
		{"replace (default)", CACertsReplace, privateOnlyPool},
		{"append", CACertsAppend, appendPool},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := validConfig()
			cfg.Issuer = srv.URL
			cfg.AllowPrivateIP = true
			cfg.CACertPath = pemPath
			cfg.CACertMode = tt.mode

			v, err := NewValidator(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)
			roots := clientRootCAs(t, v.httpClient)
			assert.True(t, roots.Equal(tt.wantPool))

			principal, err := v.Validate(t.Context(), key.mint(t, srv.URL))
			require.NoError(t, err)
			assert.Equal(t, testSubject, principal.Subject)
		})
	}
}

func TestCACertModeHTTPClientRootCAs(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	pemPath, privateOnlyPool, appendPool := writeTestServerCA(t, srv)

	tests := []struct {
		name     string
		mode     CACertMode
		wantPool *x509.CertPool
	}{
		{"replace", CACertsReplace, privateOnlyPool},
		{"append", CACertsAppend, appendPool},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, err := newHTTPClient(nil, httpClientOptions{
				caCertPath: pemPath,
				caCertMode: tt.mode,
				redirects:  RedirectsSameHost,
			})
			require.NoError(t, err)
			roots := clientRootCAs(t, client)
			assert.True(t, roots.Equal(tt.wantPool))
		})
	}
}

func writeTestServerCA(t *testing.T, srv *httptest.Server) (string, *x509.CertPool, *x509.CertPool) {
	t.Helper()

	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	pemPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemPath, bundle, 0o600))
	privateOnlyPool := x509.NewCertPool()
	require.True(t, privateOnlyPool.AppendCertsFromPEM(bundle))
	appendPool, err := x509.SystemCertPool()
	require.NoError(t, err)
	require.True(t, appendPool.AppendCertsFromPEM(bundle))
	return pemPath, privateOnlyPool, appendPool
}

func clientRootCAs(t *testing.T, client *http.Client) *x509.CertPool {
	t.Helper()

	capped, ok := client.Transport.(limitedTransport)
	require.True(t, ok)
	validating, ok := capped.base.(*networking.ValidatingTransport)
	require.True(t, ok)
	transport, ok := validating.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.TLSClientConfig)
	require.NotNil(t, transport.TLSClientConfig.RootCAs)
	return transport.TLSClientConfig.RootCAs
}
