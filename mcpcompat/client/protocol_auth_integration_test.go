// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client_test

// Authentication challenges (401, WWW-Authenticate, RFC 9728) over a real client.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gosdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/client"
	"github.com/stacklok/toolhive-core/mcpcompat/client/transport"
)

// TestProtocolStatus_AuthChallengeOnInitialize covers a 401 on fallback
// initialize, before the SDK has adopted a session ID to clean up.
func TestProtocolStatus_AuthChallengeOnInitialize(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		headers    []string // WWW-Authenticate values, one header line each
		body       string
		wantURL    string
		wantSubstr string
	}{
		{name: "bearer with resource_metadata, empty body", headers: []string{bearerChallenge}, wantURL: resourceMetadataURL},
		{name: "bearer with resource_metadata, text body", headers: []string{bearerChallenge}, body: "token required",
			wantURL: resourceMetadataURL, wantSubstr: "token required"},
		{name: "missing header", headers: nil, wantURL: ""},
		{name: "challenge without resource_metadata", headers: []string{`Bearer realm="mcp"`}, wantURL: ""},
		{name: "malformed unterminated quote", headers: []string{`Bearer resource_metadata="https://x.test/meta`}, wantURL: ""},
		{name: "multiple header lines, parameter in the second",
			headers: []string{`Basic realm="legacy"`, bearerChallenge}, wantURL: resourceMetadataURL},
		{name: "multiple resource_metadata values, first wins",
			headers: []string{`Bearer resource_metadata="https://first.test/m", Bearer resource_metadata="https://second.test/m"`},
			wantURL: "https://first.test/m"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ss := newStatusServer(t, func(w http.ResponseWriter, r *http.Request, _ rpcCall) bool {
				if r.Method == http.MethodPost {
					for _, h := range tc.headers {
						w.Header().Add("WWW-Authenticate", h)
					}
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, tc.body)
					return true
				}
				return false
			})

			c := newStatusClient(t, ss.URL)
			ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
			defer cancel()
			_, err := c.Initialize(ctx, initRequest())
			require.Error(t, err)

			assertAuthRequired(t, err, tc.wantURL)
			assert.False(t, errors.Is(err, transport.ErrLegacySSEServer), "401 must not be legacy SSE: %v", err)
			assert.False(t, errors.Is(err, transport.ErrSessionTerminated), "401 must not be a session error: %v", err)
			if tc.wantSubstr != "" {
				assert.Contains(t, err.Error(), tc.wantSubstr)
			}
			assert.False(t, c.IsInitialized())
		})
	}
}

func assertAuthRequired(t *testing.T, err error, wantURL string) {
	t.Helper()
	assert.True(t, errors.Is(err, transport.ErrUnauthorized), "ErrUnauthorized: %v", err)
	assert.True(t, errors.Is(err, transport.ErrAuthorizationRequired), "ErrAuthorizationRequired: %v", err)
	var te *transport.Error
	assert.True(t, errors.As(err, &te), "*transport.Error: %v", err)
	var are *transport.AuthorizationRequiredError
	if assert.True(t, errors.As(err, &are), "*AuthorizationRequiredError: %v", err) {
		assert.Equal(t, wantURL, are.ResourceMetadataURL)
	}
}

const (
	fallbackTestLegacyVersion = "2025-06-18"
	discoverMethod            = "server/discover"
	initializeMethod          = "initialize"
)

// TestProtocolStatus_AuthChallengeAfterVersionFallback covers #544: a failed
// server/discover probe and the legacy initialize share one Connect call.
func TestProtocolStatus_AuthChallengeAfterVersionFallback(t *testing.T) {
	t.Parallel()

	const (
		probeBody = "Unsupported protocol version: 2026-07-28"
		probeAuth = "discovery requires credentials"
		initBody  = "legacy initialize rejected"
		legacyURL = "https://legacy.example.test/.well-known/oauth-protected-resource"
	)
	cases := []struct {
		name       string
		probe401   bool
		supported  string
		initStatus int
		initURL    string
		initBody   string
		wantURL    string
		wantBody   string
		wantLegacy bool
	}{
		{name: "400 then 401 with challenge B", supported: fallbackTestLegacyVersion, initStatus: http.StatusUnauthorized,
			initURL: legacyURL, initBody: initBody, wantURL: legacyURL, wantBody: initBody},
		{name: "400 then empty headerless 401", supported: "2099-01-01", initStatus: http.StatusUnauthorized},
		{name: "400 then 405 remains legacy SSE", supported: fallbackTestLegacyVersion, initStatus: http.StatusMethodNotAllowed,
			initBody: initBody, wantLegacy: true, wantBody: initBody},
		{name: "401 A then 404 keeps A", probe401: true, initStatus: http.StatusNotFound, initBody: initBody,
			wantURL: resourceMetadataURL, wantBody: probeAuth},
		{name: "401 A then 405 keeps A", probe401: true, initStatus: http.StatusMethodNotAllowed, initBody: initBody,
			wantURL: resourceMetadataURL, wantBody: probeAuth},
		{name: "401 A then 400 keeps A", probe401: true, initStatus: http.StatusBadRequest, initBody: initBody,
			wantURL: resourceMetadataURL, wantBody: probeAuth},
		{name: "401 then 403 is not auth", probe401: true, initStatus: http.StatusForbidden, initBody: initBody,
			wantLegacy: true, wantBody: initBody},
		{name: "401 A then 401 B selects B", probe401: true, initStatus: http.StatusUnauthorized,
			initURL: legacyURL, initBody: initBody, wantURL: legacyURL, wantBody: initBody},
		{name: "401 A then empty headerless 401", probe401: true, initStatus: http.StatusUnauthorized},
		{name: "401 then 503 is not auth", probe401: true, initStatus: http.StatusServiceUnavailable,
			initBody: "upstream reported 401 Unauthorized", wantBody: "upstream reported 401 Unauthorized"},
		{name: "401 then 200 RPC error is not auth", probe401: true, initStatus: http.StatusOK,
			initBody: "application says 401 Unauthorized", wantBody: "application says 401 Unauthorized"},
		{name: "401 then unsupported initialize result is not auth", probe401: true, initStatus: http.StatusOK,
			wantBody: "2099-01-01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var discovers, initializes atomic.Int32
			ss := newStatusServer(t, func(w http.ResponseWriter, r *http.Request, call rpcCall) bool {
				if r.Method != http.MethodPost {
					return false
				}
				switch call.Method {
				case discoverMethod:
					discovers.Add(1)
					w.Header().Set("WWW-Authenticate", bearerChallenge)
					if tc.probe401 {
						http.Error(w, probeAuth, http.StatusUnauthorized)
					} else {
						writeRPCError(w, http.StatusBadRequest, call.ID, gosdk.CodeUnsupportedProtocolVersion, probeBody,
							gosdk.UnsupportedProtocolVersionData{Supported: []string{tc.supported}})
					}
				case initializeMethod:
					initializes.Add(1)
					if tc.initStatus == http.StatusOK {
						if tc.initBody != "" {
							writeRPCError(w, http.StatusOK, call.ID, jsonrpc.CodeInternalError, tc.initBody, nil)
						} else {
							w.Header().Set("Content-Type", "application/json")
							_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"protocolVersion":"2099-01-01","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`, call.ID)
						}
						return true
					}
					if tc.initURL != "" {
						w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+tc.initURL+`"`)
					}
					w.WriteHeader(tc.initStatus)
					_, _ = io.WriteString(w, tc.initBody)
				default:
					return false
				}
				return true
			})

			c := newStatusClient(t, ss.URL)
			ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
			defer cancel()
			_, err := c.Initialize(ctx, initRequest())

			require.EqualValues(t, 1, discovers.Load(), "server/discover POSTs")
			require.EqualValues(t, 1, initializes.Load(), "fallback initialize POSTs")
			require.Error(t, err)
			assert.Zero(t, ss.deletes.Load(), "no session was established")
			assert.False(t, c.IsInitialized())
			if tc.initStatus == http.StatusUnauthorized || tc.wantURL != "" {
				assertAuthRequired(t, err, tc.wantURL)
			} else {
				assert.NotErrorIs(t, err, transport.ErrUnauthorized)
				assert.NotErrorIs(t, err, transport.ErrAuthorizationRequired)
			}
			if tc.wantLegacy {
				assert.ErrorIs(t, err, transport.ErrLegacySSEServer)
			} else {
				assert.NotErrorIs(t, err, transport.ErrLegacySSEServer)
			}
			assert.NotErrorIs(t, err, transport.ErrSessionTerminated)
			if tc.wantBody != "" {
				assert.Contains(t, err.Error(), tc.wantBody)
			}
			assert.NotContains(t, err.Error(), probeBody)
			if tc.wantBody != probeAuth {
				assert.NotContains(t, err.Error(), probeAuth)
			} else {
				assert.NotContains(t, err.Error(), tc.initBody)
			}
			if tc.initStatus == http.StatusOK && tc.initBody != "" {
				var rpcErr *jsonrpc.Error
				require.ErrorAs(t, err, &rpcErr)
				assert.Equal(t, tc.initBody, rpcErr.Message)
			}
		})
	}
}

// TestProtocolStatus_RedirectedInitialize checks that the capture follows the
// SDK send, even when a caller-supplied redirect policy changes POST to GET and
// user headers override the protocol version and Authorization.
func TestProtocolStatus_RedirectedInitialize(t *testing.T) {
	t.Parallel()
	const targetURL = "https://redirect.example.test/oauth-metadata"
	type callerKey struct{}
	var discovers, initializes, redirects atomic.Int32
	ss := newStatusServer(t, func(w http.ResponseWriter, r *http.Request, call rpcCall) bool {
		assert.Equal(t, fallbackTestLegacyVersion, r.Header.Get("MCP-Protocol-Version"))
		assert.Equal(t, "Bearer caller", r.Header.Get("Authorization"))
		switch {
		case call.Method == discoverMethod:
			discovers.Add(1)
			w.Header().Set("WWW-Authenticate", bearerChallenge)
			http.Error(w, "probe rejected", http.StatusUnauthorized)
		case call.Method == initializeMethod:
			initializes.Add(1)
			http.Redirect(w, r, "/redirected", http.StatusFound)
		case r.URL.Path == "/redirected" && r.Method == http.MethodGet:
			redirects.Add(1)
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+targetURL+`"`)
			http.Error(w, "redirect target rejected", http.StatusUnauthorized)
		default:
			return false
		}
		return true
	})
	hc, err := isolatedHTTPClient()
	require.NoError(t, err)
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) != 1 || req.URL.Host != via[0].URL.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}
	c, err := client.NewStreamableHttpClient(ss.URL,
		transport.WithHTTPBasicClient(hc),
		transport.WithHTTPHeaders(map[string]string{"Authorization": "Bearer static", "MCP-Protocol-Version": fallbackTestLegacyVersion}),
		transport.WithHTTPHeaderFunc(func(ctx context.Context) map[string]string {
			caller, _ := ctx.Value(callerKey{}).(string)
			return map[string]string{"Authorization": "Bearer " + caller}
		}),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), callerKey{}, "caller"), statusTestTimeout)
	defer cancel()
	_, err = c.Initialize(ctx, initRequest())
	require.Error(t, err)
	assertAuthRequired(t, err, targetURL)
	assert.Contains(t, err.Error(), "redirect target rejected")
	assert.NotContains(t, err.Error(), "probe rejected")
	assert.EqualValues(t, 1, discovers.Load())
	assert.EqualValues(t, 1, initializes.Load())
	assert.EqualValues(t, 1, redirects.Load())
	assert.Zero(t, ss.deletes.Load())
}

// TestProtocolStatus_CleanupResponseDoesNotOverwriteChallenge checks the other
// ordering: once the initialized notification returns 401, the cleanup DELETE
// must not replace its status, header or body, even if cleanup also returns 401.
func TestProtocolStatus_CleanupResponseDoesNotOverwriteChallenge(t *testing.T) {
	t.Parallel()

	const (
		initialBody = "initial challenge"
		cleanupBody = "cleanup rejection"
	)
	cases := []struct {
		name          string
		cleanupStatus int
		wantURL       string
	}{
		{name: "401 A then 404", cleanupStatus: http.StatusNotFound, wantURL: resourceMetadataURL},
		{name: "401 A then 405", cleanupStatus: http.StatusMethodNotAllowed, wantURL: resourceMetadataURL},
		{name: "401 A then 401 B", cleanupStatus: http.StatusUnauthorized, wantURL: resourceMetadataURL},
		{name: "headerless 401 then 401 B", cleanupStatus: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var notifications atomic.Int32
			ss := newStatusServer(t, func(w http.ResponseWriter, r *http.Request, call rpcCall) bool {
				switch {
				case r.Method == http.MethodPost && call.Method == "notifications/initialized":
					notifications.Add(1)
					if tc.wantURL != "" {
						w.Header().Set("WWW-Authenticate", bearerChallenge)
					}
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, initialBody)
				case r.Method == http.MethodDelete:
					w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://cleanup.test/other"`)
					http.Error(w, cleanupBody, tc.cleanupStatus)
				default:
					return false
				}
				return true
			})

			c := newStatusClient(t, ss.URL)
			ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
			defer cancel()
			_, err := c.Initialize(ctx, initRequest())

			require.EqualValues(t, 1, notifications.Load(), "notifications/initialized POSTs")
			require.EqualValues(t, 1, ss.deletes.Load(), "cleanup DELETEs")
			require.Error(t, err)
			assertAuthRequired(t, err, tc.wantURL)
			assert.NotErrorIs(t, err, transport.ErrLegacySSEServer)
			assert.Contains(t, err.Error(), initialBody)
			assert.NotContains(t, err.Error(), cleanupBody)
		})
	}
}

// TestProtocolStatus_AuthChallengeMidSession covers 401 on a regular call of an
// already-initialized session.
func TestProtocolStatus_AuthChallengeMidSession(t *testing.T) {
	t.Parallel()

	t.Run("JSON-RPC error body keeps status, challenge and the session", func(t *testing.T) {
		t.Parallel()
		arm := armed()
		ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, call rpcCall) {
			w.Header().Set("WWW-Authenticate", bearerChallenge)
			writeRPCError(w, http.StatusUnauthorized, call.ID, -32001, "token expired", nil)
		}))
		c := newInitializedClient(t, ss.URL)

		ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
		defer cancel()
		_, err := callEcho(ctx, c, "x")
		require.Error(t, err)
		assertAuthRequired(t, err, resourceMetadataURL)
		assert.False(t, errors.Is(err, transport.ErrSessionTerminated), "got %v", err)

		var wire *jsonrpc.Error
		if assert.True(t, errors.As(err, &wire), "decoded JSON-RPC error should be retained: %v", err) {
			assert.Equal(t, "token expired", wire.Message)
		}
		requireUsable(t, c, "after-401")
	})

	t.Run("empty body is still classified by numeric status", func(t *testing.T) {
		t.Parallel()
		arm := armed()
		ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, _ rpcCall) {
			w.Header().Set("WWW-Authenticate", bearerChallenge)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		c := newInitializedClient(t, ss.URL)

		ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
		defer cancel()
		_, err := callEcho(ctx, c, "x")
		require.Error(t, err)
		assertAuthRequired(t, err, resourceMetadataURL)
		assert.False(t, errors.Is(err, transport.ErrSessionTerminated), "got %v", err)
		// Recovery is deliberately not asserted: go-sdk treats a bodiless 401 as
		// a connection-level failure.
	})

	t.Run("403 is not an authentication challenge", func(t *testing.T) {
		t.Parallel()
		arm := armed()
		ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, _ rpcCall) {
			http.Error(w, "Unauthorized: denied by policy", http.StatusForbidden)
		}))
		c := newInitializedClient(t, ss.URL)

		ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
		defer cancel()
		_, err := callEcho(ctx, c, "x")
		require.Error(t, err)
		assert.False(t, errors.Is(err, transport.ErrUnauthorized), "body text must not drive classification: %v", err)
		assert.Contains(t, err.Error(), "denied by policy")
	})
}
