// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive-core/env/mocks"
)

func TestNewHttpClientBuilder(t *testing.T) {
	t.Parallel()

	builder := NewHttpClientBuilder()

	assert.Equal(t, HttpTimeout, builder.clientTimeout)
	assert.Equal(t, 10*time.Second, builder.tlsHandshakeTimeout)
	assert.Equal(t, 10*time.Second, builder.responseHeaderTimeout)
	assert.Empty(t, builder.caCertPath)
	assert.Empty(t, builder.authTokenFile)
	assert.False(t, builder.allowPrivate)
	assert.NotNil(t, builder.envReader)
}

func TestNewHostScopedClientBuilder(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		host              string
		allowPrivateIPs   bool
		insecureAllowHTTP bool
		wantAllowPrivate  bool
		wantInsecureHTTP  bool
	}{
		{
			name: "external host, guarded by default",
			host: testIdpExampleHost,
		},
		{
			name:             "external host, allowPrivateIPs widens only the private-IP gate",
			host:             testIdpExampleHost,
			allowPrivateIPs:  true,
			wantAllowPrivate: true,
			wantInsecureHTTP: false,
		},
		{
			name:              "external host, insecureAllowHTTP widens both gates",
			host:              testIdpExampleHost,
			insecureAllowHTTP: true,
			wantAllowPrivate:  true,
			wantInsecureHTTP:  true,
		},
		{
			name:             "loopback host is exempted from both gates regardless of flags",
			host:             "127.0.0.1:8443",
			wantAllowPrivate: true,
			wantInsecureHTTP: true,
		},
		{
			name:             "loopback host stays exempted even with allowPrivateIPs also set",
			host:             hostLocalhost,
			allowPrivateIPs:  true,
			wantAllowPrivate: true,
			wantInsecureHTTP: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := NewHostScopedClientBuilder(tt.host, tt.allowPrivateIPs, tt.insecureAllowHTTP)

			assert.Equal(t, tt.wantAllowPrivate, builder.allowPrivate, "allowPrivate mismatch")
			assert.Equal(t, tt.wantInsecureHTTP, builder.insecureAllowHTTP, "insecureAllowHTTP mismatch")
		})
	}
}

// TestNewHostScopedClientBuilder_InsecureDisableURLValidationEnvVar pins that
// the env var widens both gates the same way a loopback host does.
// NewHostScopedClientBuilder can't accept an injected reader without breaking
// its exported signature, so this test still has to reach for the real
// process environment; kept as a standalone test (not a table case) because
// t.Setenv is incompatible with t.Parallel. See
// TestNewHostScopedClientBuilderWithReader for the dependency-injected
// equivalent that avoids mutating process-wide state.
func TestNewHostScopedClientBuilder_InsecureDisableURLValidationEnvVar(t *testing.T) {
	t.Setenv("INSECURE_DISABLE_URL_VALIDATION", "true")

	builder := NewHostScopedClientBuilder(testIdpExampleHost, false, false)

	assert.True(t, builder.allowPrivate, "env var must widen the private-IP gate")
	assert.True(t, builder.insecureAllowHTTP, "env var must widen the HTTP scheme gate")
}

// TestNewHostScopedClientBuilderWithReader pins that
// NewHostScopedClientBuilderWithReader consults the injected env.Reader (not
// the real OS environment) when computing allowInsecure, and that the same
// reader is left installed on the returned builder for subsequent use.
func TestNewHostScopedClientBuilderWithReader(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockReader := mocks.NewMockReader(ctrl)
	mockReader.EXPECT().Getenv("INSECURE_DISABLE_URL_VALIDATION").Return("true")

	builder := NewHostScopedClientBuilderWithReader(testIdpExampleHost, false, false, mockReader)

	assert.True(t, builder.allowPrivate, "injected reader must widen the private-IP gate")
	assert.True(t, builder.insecureAllowHTTP, "injected reader must widen the HTTP scheme gate")
	assert.Same(t, mockReader, builder.envReader, "the injected reader must remain installed on the builder")
}

// TestNewHostScopedClientBuilderWithReader_NilReader is a regression test:
// WithEnvReader used to store a nil reader as-is, so
// NewHostScopedClientBuilderWithReader(..., nil) panicked on the nil-interface
// Getenv call. WithEnvReader now normalizes nil to &env.OSReader{}, matching
// the fallback ValidatingTransport.RoundTrip already does.
func TestNewHostScopedClientBuilderWithReader_NilReader(t *testing.T) {
	t.Parallel()

	require.NotPanics(t, func() {
		builder := NewHostScopedClientBuilderWithReader(testIdpExampleHost, false, false, nil)
		assert.NotNil(t, builder.envReader, "nil reader must be normalized rather than stored as-is")
		assert.IsType(t, &env.OSReader{}, builder.envReader)
	})
}

func TestHttpClientBuilder_WithCABundle(t *testing.T) {
	t.Parallel()

	builder := NewHttpClientBuilder()
	path := "/path/to/ca.crt"

	result := builder.WithCABundle(path)

	assert.Same(t, builder, result) // fluent interface
	assert.Equal(t, path, builder.caCertPath)
}

func TestHttpClientBuilder_WithTokenFromFile(t *testing.T) {
	t.Parallel()

	builder := NewHttpClientBuilder()
	path := "/path/to/token"

	result := builder.WithTokenFromFile(path)

	assert.Same(t, builder, result) // fluent interface
	assert.Equal(t, path, builder.authTokenFile)
}

func TestHttpClientBuilder_WithPrivateIPs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		allow bool
	}{
		{
			name:  "allow private IPs",
			allow: true,
		},
		{
			name:  "disallow private IPs",
			allow: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := NewHttpClientBuilder()
			result := builder.WithPrivateIPs(tt.allow)

			assert.Same(t, builder, result) // fluent interface
			assert.Equal(t, tt.allow, builder.allowPrivate)
		})
	}
}

func TestHttpClientBuilder_WithEnvReader(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockReader := mocks.NewMockReader(ctrl)

	builder := NewHttpClientBuilder()
	result := builder.WithEnvReader(mockReader)

	assert.Same(t, builder, result) // fluent interface
	assert.Same(t, mockReader, builder.envReader)
}

func TestHttpClientBuilder_Build(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		setupBuilder   func() *HttpClientBuilder
		setupFiles     func(t *testing.T) (string, string) // returns caCertPath, tokenPath
		expectError    bool
		errorContains  string
		validateClient func(t *testing.T, client *http.Client)
	}{
		{
			name: "basic client without options",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(_ *testing.T) (string, string) {
				return "", ""
			},
			expectError: false,
			validateClient: func(t *testing.T, client *http.Client) {
				t.Helper()
				assert.Equal(t, HttpTimeout, client.Timeout)
				assert.IsType(t, &ValidatingTransport{}, client.Transport)
			},
		},
		{
			name: "client with valid CA bundle",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(t *testing.T) (string, string) {
				t.Helper()
				// Create a valid CA certificate for testing
				caCert := `-----BEGIN CERTIFICATE-----
MIIDeTCCAmGgAwIBAgIUN4MtKQdT5lEx53a3ZnUoSuAQ5fswDQYJKoZIhvcNAQEL
BQAwTDELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxDTALBgNVBAcMBFRlc3Qx
DTALBgNVBAoMBFRlc3QxEDAOBgNVBAMMB1Rlc3QgQ0EwHhcNMjUwNzA3MTMyNzIw
WhcNMjYwNzA3MTMyNzIwWjBMMQswCQYDVQQGEwJVUzENMAsGA1UECAwEVGVzdDEN
MAsGA1UEBwwEVGVzdDENMAsGA1UECgwEVGVzdDEQMA4GA1UEAwwHVGVzdCBDQTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAN/hmz1T3M+HSjarU4qk8oMz
sYX/PI+TMPC5rHSbQ1+Tve2EwbDKUu2d4wT60lHlcVJ3eEw4N6OuRq6DV2mgmbcY
RzJLorgqLG7WsXv660azu0Ln14kK1z+x4cAYzvQ9x54g1PPep7RNPNUEBex0AjG+
m3BZSk42t76TJg/82KxT2KmmNs6iUwXBptkaGw7CSBKGQOMq00jq0Xcp+ttfZtfx
IGZ9Q5ABc/j1FhPW96NxYbkdTJrhSbsoxWeRx8RSr5r5ZsP4IBw25t3oL8SZKNsR
Ln3Whb9GkupnAfVHxAPOTSwttLa1RqFJJwpBUQErSyD7aoisd5/pMjw0+9wk/IEC
AwEAAaNTMFEwHQYDVR0OBBYEFCl3yBkrEQ9qGGSPanmhwNqyqy7/MB8GA1UdIwQY
MBaAFCl3yBkrEQ9qGGSPanmhwNqyqy7/MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI
hvcNAQELBQADggEBAFpv9f+xbCjuvaaNJg1s8UtVzgiJXkMYfvD+EvN2FRHkR++0
PIpeq1khxoP/INCXFBDz2+4N7nZUi79FH+IkXVAAK9w1Vg8mFOHkiRpCvHxOMU3J
FN0qsmIyA3D8LYQwJZDi6QE9qiNKGTnk7h676rAgk+ez2NS+nJNHUrPKu5zVCU4r
SaYEYg/JrY5DzgHel85LjteLiGE+6HVf8kKXAxSmxdxTDH73jdpEBtxVYxhnnxpF
d3JSN0mL1/vDlI27PofXsisvLH29wRo4Cev+naGLtdB5D8tZ6F6WBYaa9ZK86JSJ
lT/G27CBRUlDiDhthwY1dccTCFhICg6ENUGqh2I=
-----END CERTIFICATE-----`
				tmpFile := filepath.Join(t.TempDir(), "ca.crt")
				require.NoError(t, os.WriteFile(tmpFile, []byte(caCert), 0644))
				return tmpFile, ""
			},
			expectError: false,
			validateClient: func(t *testing.T, client *http.Client) {
				t.Helper()
				transport := client.Transport.(*ValidatingTransport)
				httpTransport := transport.Transport.(*http.Transport)
				assert.NotNil(t, httpTransport.TLSClientConfig)
				assert.NotNil(t, httpTransport.TLSClientConfig.RootCAs)
				assert.Equal(t, uint16(tls.VersionTLS12), httpTransport.TLSClientConfig.MinVersion)
			},
		},
		{
			name: "client with valid token file",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(t *testing.T) (string, string) {
				t.Helper()
				tokenFile := filepath.Join(t.TempDir(), "token")
				require.NoError(t, os.WriteFile(tokenFile, []byte("test-token-123"), 0644))
				return "", tokenFile
			},
			expectError: false,
			validateClient: func(t *testing.T, client *http.Client) {
				t.Helper()
				assert.IsType(t, &oauth2.Transport{}, client.Transport)
			},
		},
		{
			name: "client with CA bundle and token",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(t *testing.T) (string, string) {
				t.Helper()
				caCert := `-----BEGIN CERTIFICATE-----
MIIDeTCCAmGgAwIBAgIUN4MtKQdT5lEx53a3ZnUoSuAQ5fswDQYJKoZIhvcNAQEL
BQAwTDELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxDTALBgNVBAcMBFRlc3Qx
DTALBgNVBAoMBFRlc3QxEDAOBgNVBAMMB1Rlc3QgQ0EwHhcNMjUwNzA3MTMyNzIw
WhcNMjYwNzA3MTMyNzIwWjBMMQswCQYDVQQGEwJVUzENMAsGA1UECAwEVGVzdDEN
MAsGA1UEBwwEVGVzdDENMAsGA1UECgwEVGVzdDEQMA4GA1UEAwwHVGVzdCBDQTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAN/hmz1T3M+HSjarU4qk8oMz
sYX/PI+TMPC5rHSbQ1+Tve2EwbDKUu2d4wT60lHlcVJ3eEw4N6OuRq6DV2mgmbcY
RzJLorgqLG7WsXv660azu0Ln14kK1z+x4cAYzvQ9x54g1PPep7RNPNUEBex0AjG+
m3BZSk42t76TJg/82KxT2KmmNs6iUwXBptkaGw7CSBKGQOMq00jq0Xcp+ttfZtfx
IGZ9Q5ABc/j1FhPW96NxYbkdTJrhSbsoxWeRx8RSr5r5ZsP4IBw25t3oL8SZKNsR
Ln3Whb9GkupnAfVHxAPOTSwttLa1RqFJJwpBUQErSyD7aoisd5/pMjw0+9wk/IEC
AwEAAaNTMFEwHQYDVR0OBBYEFCl3yBkrEQ9qGGSPanmhwNqyqy7/MB8GA1UdIwQY
MBaAFCl3yBkrEQ9qGGSPanmhwNqyqy7/MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI
hvcNAQELBQADggEBAFpv9f+xbCjuvaaNJg1s8UtVzgiJXkMYfvD+EvN2FRHkR++0
PIpeq1khxoP/INCXFBDz2+4N7nZUi79FH+IkXVAAK9w1Vg8mFOHkiRpCvHxOMU3J
FN0qsmIyA3D8LYQwJZDi6QE9qiNKGTnk7h676rAgk+ez2NS+nJNHUrPKu5zVCU4r
SaYEYg/JrY5DzgHel85LjteLiGE+6HVf8kKXAxSmxdxTDH73jdpEBtxVYxhnnxpF
d3JSN0mL1/vDlI27PofXsisvLH29wRo4Cev+naGLtdB5D8tZ6F6WBYaa9ZK86JSJ
lT/G27CBRUlDiDhthwY1dccTCFhICg6ENUGqh2I=
-----END CERTIFICATE-----`
				caCertFile := filepath.Join(t.TempDir(), "ca.crt")
				require.NoError(t, os.WriteFile(caCertFile, []byte(caCert), 0644))

				tokenFile := filepath.Join(t.TempDir(), "token")
				require.NoError(t, os.WriteFile(tokenFile, []byte("test-token-456"), 0644))

				return caCertFile, tokenFile
			},
			expectError: false,
			validateClient: func(t *testing.T, client *http.Client) {
				t.Helper()
				// Should have oauth2 transport wrapping validating transport
				authTransport := client.Transport.(*oauth2.Transport)
				assert.IsType(t, &ValidatingTransport{}, authTransport.Base)
			},
		},
		{
			name: "client with private IPs allowed",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder().WithPrivateIPs(true)
			},
			setupFiles: func(_ *testing.T) (string, string) {
				return "", ""
			},
			expectError: false,
			validateClient: func(t *testing.T, client *http.Client) {
				t.Helper()
				transport := client.Transport.(*ValidatingTransport)
				httpTransport := transport.Transport.(*http.Transport)
				assert.Nil(t, httpTransport.DialContext, "dial guard must be absent when private IPs are allowed")
				assert.False(t, httpTransport.DisableKeepAlives, "keep-alives may stay enabled when no dial guard is installed")
			},
		},
		{
			name: "client with private IPs disallowed",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder().WithPrivateIPs(false)
			},
			setupFiles: func(_ *testing.T) (string, string) {
				return "", ""
			},
			expectError: false,
			validateClient: func(t *testing.T, client *http.Client) {
				t.Helper()
				transport := client.Transport.(*ValidatingTransport)
				httpTransport := transport.Transport.(*http.Transport)
				assert.NotNil(t, httpTransport.DialContext, "dial guard must be installed when private IPs are disallowed")
				assert.True(t, httpTransport.DisableKeepAlives,
					"keep-alives must be disabled whenever the dial guard is installed, "+
						"otherwise a pooled connection skips the per-dial check on later requests")
			},
		},
		{
			name: "invalid CA certificate file",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(t *testing.T) (string, string) {
				t.Helper()
				tmpFile := filepath.Join(t.TempDir(), "invalid-ca.crt")
				require.NoError(t, os.WriteFile(tmpFile, []byte("invalid cert data"), 0644))
				return tmpFile, ""
			},
			expectError:   true,
			errorContains: "failed to parse CA certificate bundle",
		},
		{
			name: "missing CA certificate file",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(_ *testing.T) (string, string) {
				return "/nonexistent/ca.crt", ""
			},
			expectError:   true,
			errorContains: "failed to read CA certificate bundle",
		},
		{
			name: "missing token file",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(_ *testing.T) (string, string) {
				return "", "/nonexistent/token"
			},
			expectError:   true,
			errorContains: "failed to create token source",
		},
		{
			name: "empty token file",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(t *testing.T) (string, string) {
				t.Helper()
				tmpFile := filepath.Join(t.TempDir(), "empty-token")
				require.NoError(t, os.WriteFile(tmpFile, []byte(""), 0644))
				return "", tmpFile
			},
			expectError:   true,
			errorContains: testAuthTokenEmptyErrMsg,
		},
		{
			name: "token file with whitespace only",
			setupBuilder: func() *HttpClientBuilder {
				return NewHttpClientBuilder()
			},
			setupFiles: func(t *testing.T) (string, string) {
				t.Helper()
				tmpFile := filepath.Join(t.TempDir(), "whitespace-token")
				require.NoError(t, os.WriteFile(tmpFile, []byte("   \n\t   "), 0644))
				return "", tmpFile
			},
			expectError:   true,
			errorContains: testAuthTokenEmptyErrMsg,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := tt.setupBuilder()
			caCertPath, tokenPath := tt.setupFiles(t)

			if caCertPath != "" {
				builder.WithCABundle(caCertPath)
			}
			if tokenPath != "" {
				builder.WithTokenFromFile(tokenPath)
			}

			client, err := builder.Build()

			if tt.expectError {
				assert.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
				assert.Nil(t, client)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, client)
				if tt.validateClient != nil {
					tt.validateClient(t, client)
				}
			}
		})
	}
}

// TestHttpClientBuilder_Build_KeepAlivePairing pins that the per-dial SSRF
// guard and DisableKeepAlives can only appear together: a pooled, kept-alive
// connection would otherwise reuse a previously-validated dial and skip the
// guard on later requests through that connection.
func TestHttpClientBuilder_Build_KeepAlivePairing(t *testing.T) {
	t.Parallel()

	t.Run("private IPs disallowed: guard installed, keep-alives disabled", func(t *testing.T) {
		t.Parallel()

		client, err := NewHttpClientBuilder().WithPrivateIPs(false).Build()
		require.NoError(t, err)

		transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
		assert.NotNil(t, transport.DialContext)
		assert.True(t, transport.DisableKeepAlives)
	})

	t.Run("private IPs allowed: guard absent, keep-alives left enabled", func(t *testing.T) {
		t.Parallel()

		client, err := NewHttpClientBuilder().WithPrivateIPs(true).Build()
		require.NoError(t, err)

		transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
		assert.Nil(t, transport.DialContext)
		assert.False(t, transport.DisableKeepAlives)
	})
}

func TestValidatingTransport_RoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		url               string
		insecureAllowHTTP bool
		expectError       bool
		errorContains     string
	}{
		{
			name:              testNameValidHTTPSURL,
			url:               "https://example.com/test",
			insecureAllowHTTP: false,
			expectError:       false,
		},
		{
			name:              "HTTP URL (not HTTPS)",
			url:               "http://example.com/test",
			insecureAllowHTTP: false,
			expectError:       true,
			errorContains:     "is not HTTPS scheme",
		},
		{
			name:              "malformed URL",
			url:               testNotAURL,
			insecureAllowHTTP: false,
			expectError:       true,
			errorContains:     "is not HTTPS scheme",
		},
		{
			name:              "HTTP URL allowed with InsecureAllowHTTP",
			url:               "http://localhost:8080/test",
			insecureAllowHTTP: true,
			expectError:       false,
		},
		{
			name:              "HTTPS URL still works with InsecureAllowHTTP",
			url:               "https://example.com/test",
			insecureAllowHTTP: true,
			expectError:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create a mock transport
			mockTransport := &mockRoundTripper{
				response: &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(strings.NewReader("OK")),
				},
			}

			transport := &ValidatingTransport{
				Transport:         mockTransport,
				InsecureAllowHTTP: tt.insecureAllowHTTP,
			}

			req, err := http.NewRequest("GET", tt.url, nil)
			require.NoError(t, err)

			resp, err := transport.RoundTrip(req)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
				assert.Nil(t, resp)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, resp)
				assert.True(t, mockTransport.called)
			}
		})
	}
}

// TestValidatingTransport_RoundTrip_EnvReader pins that RoundTrip consults
// the injected env.Reader (rather than the process environment) for
// INSECURE_DISABLE_URL_VALIDATION, and that a nil EnvReader falls back to the
// real OS environment.
func TestValidatingTransport_RoundTrip_EnvReader(t *testing.T) {
	t.Parallel()

	t.Run("injected reader reporting true skips validation", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockReader := mocks.NewMockReader(ctrl)
		mockReader.EXPECT().Getenv("INSECURE_DISABLE_URL_VALIDATION").Return("true")

		mockTransport := &mockRoundTripper{}
		transport := &ValidatingTransport{Transport: mockTransport, EnvReader: mockReader}

		req, err := http.NewRequest("GET", "http://example.com/test", nil)
		require.NoError(t, err)

		_, err = transport.RoundTrip(req)
		require.NoError(t, err)
		assert.True(t, mockTransport.called)
	})

	t.Run("injected reader reporting false still enforces HTTPS", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		mockReader := mocks.NewMockReader(ctrl)
		mockReader.EXPECT().Getenv("INSECURE_DISABLE_URL_VALIDATION").Return("false")

		mockTransport := &mockRoundTripper{}
		transport := &ValidatingTransport{Transport: mockTransport, EnvReader: mockReader}

		req, err := http.NewRequest("GET", "http://example.com/test", nil)
		require.NoError(t, err)

		_, err = transport.RoundTrip(req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not HTTPS scheme")
		assert.False(t, mockTransport.called)
	})

}

// TestValidatingTransport_RoundTrip_NilEnvReaderUsesOS pins that a nil
// EnvReader falls back to the real OS environment. Kept as its own
// non-parallel top-level test because t.Setenv panics if any ancestor test
// has called t.Parallel.
func TestValidatingTransport_RoundTrip_NilEnvReaderUsesOS(t *testing.T) {
	t.Setenv("INSECURE_DISABLE_URL_VALIDATION", "true")

	mockTransport := &mockRoundTripper{}
	transport := &ValidatingTransport{Transport: mockTransport}

	req, err := http.NewRequest("GET", "http://example.com/test", nil)
	require.NoError(t, err)

	_, err = transport.RoundTrip(req)
	require.NoError(t, err)
	assert.True(t, mockTransport.called)
}

func TestOAuth2Transport_RoundTrip(t *testing.T) {
	t.Parallel()

	// Create a test server to capture the Authorization header
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("X-Auth-Header", auth)
		w.WriteHeader(200)
		w.Write([]byte("OK"))
	}))
	defer server.Close()

	// Create temp token file
	tokenFile := filepath.Join(t.TempDir(), "token")
	testToken := "test-bearer-token-123"
	require.NoError(t, os.WriteFile(tokenFile, []byte(testToken), 0644))

	// Create token source and oauth2 transport
	tokenSource, err := createTokenSourceFromFile(tokenFile)
	require.NoError(t, err)

	authTransport := &oauth2.Transport{
		Source: tokenSource,
		Base:   server.Client().Transport,
	}

	// Make request
	req, err := http.NewRequest("GET", server.URL, nil)
	require.NoError(t, err)

	resp, err := authTransport.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Verify Authorization header was added
	expectedAuth := "Bearer " + testToken
	actualAuth := resp.Header.Get("X-Auth-Header")
	assert.Equal(t, expectedAuth, actualAuth)

	// Verify original request was not modified
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestCreateTokenSourceFromFile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		tokenContent  string
		expectError   bool
		errorContains string
		expectedToken string
	}{
		{
			name:          "valid token",
			tokenContent:  "valid-token-123",
			expectError:   false,
			expectedToken: "valid-token-123",
		},
		{
			name:          "token with trailing newline",
			tokenContent:  "token-with-newline\n",
			expectError:   false,
			expectedToken: "token-with-newline",
		},
		{
			name:          "token with whitespace",
			tokenContent:  "  token-with-spaces  \n\t",
			expectError:   false,
			expectedToken: "token-with-spaces",
		},
		{
			name:          "empty token",
			tokenContent:  "",
			expectError:   true,
			errorContains: testAuthTokenEmptyErrMsg,
		},
		{
			name:          "whitespace only token",
			tokenContent:  "   \n\t   ",
			expectError:   true,
			errorContains: testAuthTokenEmptyErrMsg,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create temp token file
			tokenFile := filepath.Join(t.TempDir(), "token")
			require.NoError(t, os.WriteFile(tokenFile, []byte(tt.tokenContent), 0644))

			tokenSource, err := createTokenSourceFromFile(tokenFile)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
				assert.Nil(t, tokenSource)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, tokenSource)

				// Get token from source and verify
				token, err := tokenSource.Token()
				require.NoError(t, err)
				assert.Equal(t, tt.expectedToken, token.AccessToken)
				assert.Equal(t, "Bearer", token.TokenType)
			}
		})
	}

	t.Run("missing token file", func(t *testing.T) {
		t.Parallel()

		tokenSource, err := createTokenSourceFromFile("/nonexistent/token")

		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read auth token file")
		assert.Nil(t, tokenSource)
	})
}

func TestHttpClientBuilder_TokenFileRotation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		rotate func(t *testing.T, path string)
	}{
		{
			name: "overwrite",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				require.NoError(t, os.WriteFile(path, []byte(" new\n"), 0o600))
			},
		},
		{
			name: "atomic replacement",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				next := path + ".next"
				require.NoError(t, os.WriteFile(next, []byte(" new\n"), 0o600))
				require.NoError(t, os.Rename(next, path))
			},
		},
		{
			name: "symlink switch",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				next := path + ".next"
				require.NoError(t, os.WriteFile(next, []byte(" new\n"), 0o600))
				link := path + ".link"
				require.NoError(t, os.Symlink(next, link))
				require.NoError(t, os.Rename(link, path))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "token")
			require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Received-Auth", r.Header.Get("Authorization"))
			}))
			t.Cleanup(server.Close)
			client, err := NewHttpClientBuilder().WithPrivateIPs(true).
				WithInsecureAllowHTTP(true).WithTokenFromFile(path).Build()
			require.NoError(t, err)

			getAuth := func() string {
				t.Helper()
				resp, err := client.Get(server.URL) //nolint:gosec // local test server
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				return resp.Header.Get("X-Received-Auth")
			}
			assert.Equal(t, "Bearer old", getAuth())
			tt.rotate(t, path)
			assert.Equal(t, "Bearer new", getAuth())
		})
	}
}

func TestHttpClientBuilder_TokenFileErrorsAfterBuild(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		remove  bool
		wantErr string
	}{
		{name: "removed", remove: true, wantErr: "failed to read auth token file"},
		{name: "empty", wantErr: "auth token file is empty"},
		{name: "whitespace only", content: "  \n\t", wantErr: "auth token file is empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "token")
			require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))
			var requests atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("X-Received-Auth", r.Header.Get("Authorization"))
			}))
			t.Cleanup(server.Close)
			client, err := NewHttpClientBuilder().WithPrivateIPs(true).
				WithInsecureAllowHTTP(true).WithTokenFromFile(path).Build()
			require.NoError(t, err)

			// A rotation before the first request must also be picked up.
			require.NoError(t, os.WriteFile(path, []byte("first"), 0o600))
			resp, err := client.Get(server.URL) //nolint:gosec // local test server
			require.NoError(t, err)
			assert.Equal(t, "Bearer first", resp.Header.Get("X-Received-Auth"))
			require.NoError(t, resp.Body.Close())

			if tt.remove {
				require.NoError(t, os.Remove(path))
			} else {
				require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))
			}
			resp, err = client.Get(server.URL) //nolint:bodyclose,gosec // no response on token error
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.ErrorContains(t, err, tt.wantErr)
			assert.EqualValues(t, 1, requests.Load(), "bad token must not reach the server")

			require.NoError(t, os.WriteFile(path, []byte("restored"), 0o600))
			resp, err = client.Get(server.URL) //nolint:gosec // local test server
			require.NoError(t, err)
			assert.Equal(t, "Bearer restored", resp.Header.Get("X-Received-Auth"))
			require.NoError(t, resp.Body.Close())
			assert.EqualValues(t, 2, requests.Load())
		})
	}
}

func TestHttpClientBuilder_ConcurrentTokenFileRequests(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("shared"), 0o600))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Received-Auth", r.Header.Get("Authorization"))
	}))
	t.Cleanup(server.Close)
	client, err := NewHttpClientBuilder().WithPrivateIPs(true).
		WithInsecureAllowHTTP(true).WithTokenFromFile(path).Build()
	require.NoError(t, err)

	var wg sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get(server.URL) //nolint:gosec // local test server
			if err == nil {
				if got := resp.Header.Get("X-Received-Auth"); got != "Bearer shared" {
					err = fmt.Errorf("unexpected authorization %q", got)
				}
				if closeErr := resp.Body.Close(); err == nil {
					err = closeErr
				}
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		assert.NoError(t, err)
	}
}

// mockRoundTripper is a simple mock implementation of http.RoundTripper for testing
type mockRoundTripper struct {
	response *http.Response
	err      error
	called   bool
}

func (m *mockRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	m.called = true
	if m.err != nil {
		return nil, m.err
	}
	if m.response != nil {
		return m.response, nil
	}
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader("OK")),
	}, nil
}

func mustReq(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	return &http.Request{URL: u, Host: u.Host}
}

func TestSameHostRedirectPolicy(t *testing.T) {
	t.Parallel()

	policy := SameHostRedirectPolicy()

	tests := []struct {
		name      string
		req       string
		via       []string
		wantRefus bool
	}{
		{
			name: "same host same scheme is allowed",
			req:  "https://mcp.example.com/next",
			via:  []string{testMCPStartURL},
		},
		{
			name:      "same host different port is refused (distinct service)",
			req:       "https://mcp.example.com:8443/next",
			via:       []string{testMCPStartURL},
			wantRefus: true,
		},
		{
			name:      "cross-host redirect to internal metadata endpoint is refused",
			req:       "http://169.254.169.254/latest/meta-data/",
			via:       []string{"https://mcp.example.com/.well-known/oauth-protected-resource"},
			wantRefus: true,
		},
		{
			name:      "cross-host redirect to another public host is refused",
			req:       "https://evil.example.net/x",
			via:       []string{testMCPStartURL},
			wantRefus: true,
		},
		{
			name:      "https to http downgrade on same host is refused",
			req:       "http://mcp.example.com/next",
			via:       []string{testMCPStartURL},
			wantRefus: true,
		},
		{
			name: "http to http on same host is allowed (no downgrade)",
			req:  "http://localhost:9000/next",
			via:  []string{"http://localhost:9000/start"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			via := make([]*http.Request, 0, len(tt.via))
			for _, v := range tt.via {
				via = append(via, mustReq(t, v))
			}
			err := policy(mustReq(t, tt.req), via)
			if tt.wantRefus {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrRedirectRefused)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestSameHostRedirectPolicy_CapsChain(t *testing.T) {
	t.Parallel()

	policy := SameHostRedirectPolicy()
	via := make([]*http.Request, MaxRedirects)
	for i := range via {
		via[i] = mustReq(t, testMCPStartURL)
	}
	err := policy(mustReq(t, "https://mcp.example.com/next"), via)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRedirectRefused)
}

func TestSameHostRedirectPolicy_Integration(t *testing.T) {
	t.Parallel()

	// internal stands in for an internal-only endpoint a malicious server
	// would try to reach via a cross-host redirect.
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("SECRET"))
	}))
	t.Cleanup(internal.Close)

	// attacker redirects any request to the internal endpoint (cross-host).
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			// same-host relative redirect should be followed
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		if r.URL.Path == "/ok" {
			_, _ = w.Write([]byte("OK"))
			return
		}
		http.Redirect(w, r, internal.URL, http.StatusFound)
	}))
	t.Cleanup(attacker.Close)

	client := &http.Client{CheckRedirect: SameHostRedirectPolicy()}

	t.Run("cross-host redirect is refused", func(t *testing.T) {
		t.Parallel()
		resp, err := client.Get(attacker.URL + "/evil") //nolint:bodyclose // err path, no body
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrRedirectRefused)
		if resp != nil {
			_ = resp.Body.Close()
		}
	})

	t.Run("same-host redirect is followed", func(t *testing.T) {
		t.Parallel()
		resp, err := client.Get(attacker.URL + "/same")
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "OK", string(body))
	})
}

// TestHttpClientBuilder_Build_TokenFileSetsRedirectPolicy pins that a client
// built with WithTokenFromFile refuses to replay its bearer token to a
// redirect target on a different host: oauth2.Transport re-adds the
// Authorization header on every round-trip it makes, including redirected
// requests, so without a same-host CheckRedirect policy a malicious or
// compromised server could redirect the request to an attacker-controlled
// host and capture the token.
func TestHttpClientBuilder_Build_TokenFileSetsRedirectPolicy(t *testing.T) {
	t.Parallel()

	tmpFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tmpFile, []byte("secret-token"), 0600))

	t.Run("CheckRedirect is installed when a token file is configured", func(t *testing.T) {
		t.Parallel()

		client, err := NewHttpClientBuilder().WithTokenFromFile(tmpFile).Build()
		require.NoError(t, err)
		assert.NotNil(t, client.CheckRedirect)
	})

	t.Run("CheckRedirect is left unset without a token file", func(t *testing.T) {
		t.Parallel()

		client, err := NewHttpClientBuilder().Build()
		require.NoError(t, err)
		assert.Nil(t, client.CheckRedirect)
	})

	t.Run("cross-host redirect refuses to replay the bearer token", func(t *testing.T) {
		t.Parallel()

		var gotAuthHeader string
		var redirectedRequestSeen bool
		attackerHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectedRequestSeen = true
			gotAuthHeader = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(attackerHost.Close)

		originHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, attackerHost.URL+"/steal", http.StatusFound)
		}))
		t.Cleanup(originHost.Close)

		client, err := NewHttpClientBuilder().
			WithTokenFromFile(tmpFile).
			WithPrivateIPs(true).
			WithInsecureAllowHTTP(true).
			Build()
		require.NoError(t, err)

		resp, err := client.Get(originHost.URL) //nolint:bodyclose // err path, no body
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrRedirectRefused)
		if resp != nil {
			_ = resp.Body.Close()
		}
		assert.False(t, redirectedRequestSeen, "the redirect target must never receive the request")
		assert.Empty(t, gotAuthHeader)
	})
}

type closeIdleSpyTransport struct {
	closed bool
}

func (*closeIdleSpyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, nil
}

func (s *closeIdleSpyTransport) CloseIdleConnections() {
	s.closed = true
}

func TestValidatingTransportCloseIdleConnectionsAndTimeout(t *testing.T) {
	t.Parallel()

	spy := &closeIdleSpyTransport{}
	vt := &ValidatingTransport{Transport: spy}
	vt.CloseIdleConnections()
	assert.True(t, spy.closed, "ValidatingTransport must forward CloseIdleConnections")

	client, err := NewHttpClientBuilder().WithPrivateIPs(true).Build()
	require.NoError(t, err)
	builtVT, ok := client.Transport.(*ValidatingTransport)
	require.True(t, ok)
	baseTr, ok := builtVT.Transport.(*http.Transport)
	require.True(t, ok)
	assert.Equal(t, defaultIdleConnTimeout, baseTr.IdleConnTimeout)
}
