// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/networking"
)

// timeoutNetError is a net.Error whose Timeout method reports true.
type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "timed out" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return false }

var _ net.Error = timeoutNetError{}

func TestIsTransientBuild(t *testing.T) {
	t.Parallel()

	const discoveryURL = "https://i/.well-known/openid-configuration"
	status := func(code int) error { return &discoveryStatusError{url: discoveryURL, code: code} }
	wrapRetry := func(err error) error {
		return fmt.Errorf("authn: OIDC discovery for %s failed after %d attempts: %w", "https://i", 3, err)
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"no error at all", nil, false},
		{"errDiscoveryNotTransient wrapped", fmt.Errorf("bad doc: %w", errDiscoveryNotTransient), false},
		{"status 499", status(499), false},
		{"status 500", status(500), true},
		{"status 503", status(503), true},
		{"status 408", status(408), true},
		{"status 429", status(429), true},
		{"status 404", status(404), false},
		{"status 401", status(401), false},
		{"status 302", status(302), false},
		{"status 503 wrapped like discoverWithRetry", wrapRetry(status(503)), true},
		{"status 404 wrapped like discoverWithRetry", wrapRetry(status(404)), false},
		{"private IP", &url.Error{Op: "Get", URL: "x", Err: &net.OpError{Op: "dial", Err: networking.ErrPrivateIPAddress}}, false},
		{"redirect refused sentinel", &url.Error{Err: fmt.Errorf("blocked: %w", networking.ErrRedirectRefused)}, false},
		{"redirect refused typed", &url.Error{Err: &errRedirectRefused{target: "x"}}, false},
		{"url error deadline", &url.Error{Err: context.DeadlineExceeded}, true},
		{"context canceled", context.Canceled, true},
		{"timeout net.Error", timeoutNetError{}, true},
		{"op error conn refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		{"dns error", &net.DNSError{}, true},
		{"marked transient and rewrapped",
			fmt.Errorf("authn: failed to fetch JWKS from %s: %w", "https://i/jwks", markTransient(errors.New("x"))), true},
		{"x509 unknown authority", x509.UnknownAuthorityError{}, false},
		{"TLS alert", &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}, true},
		{"plain error", errors.New("x"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isTransientBuild(tt.err))
		})
	}
}

func TestMarkTransient(t *testing.T) {
	t.Parallel()

	assert.NoError(t, markTransient(nil))

	cause := errors.New("jwks boom")
	marked := markTransient(cause)
	require.Error(t, marked)
	assert.ErrorIs(t, marked, cause)
	assert.ErrorIs(t, marked, errTransientBuild)
	assert.Equal(t, cause.Error(), marked.Error())
}

func TestDiscoveryStatusError(t *testing.T) {
	t.Parallel()

	err := &discoveryStatusError{url: "https://i/.well-known/openid-configuration", code: 503}
	assert.Equal(t, "authn: OIDC discovery endpoint https://i/.well-known/openid-configuration returned status 503", err.Error())
}

// statusHandler answers every request with code and counts requests.
func statusHandler(code int, hits *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.WriteHeader(code)
	}
}

// discoveryTrust is a trust with no JWKSURL, so construction does discovery
// against the issuer.
func discoveryTrust(id string, srv *httptest.Server) Trust {
	return Trust{ID: id, Config: testDiscoveryConfig(srv.URL)}
}

// discoveryTLSTrust is like discoveryTrust for a TLS server whose certificate
// the client does not trust.
func discoveryTLSTrust(id string, srv *httptest.Server) Trust {
	return Trust{ID: id, Config: testDiscoveryConfig(srv.URL)}
}

// TestTrustSetPlaceholder checks which build failures leave a placeholder in the
// set (ErrTrustUnavailable, CodeUnavailable) and which leave no route at all.
func TestTrustSetPlaceholder(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	notAfter := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		// build returns the trusts for NewTrustSet and a token for them.
		build func(t *testing.T) (trusts []Trust, token string)
		opts  []SetOption
		// wantUnavail holds, per TrustError in report order, whether it wraps
		// ErrTrustUnavailable.
		wantUnavail []bool
		wantCause   error
		wantCode    Code
		wantReason  Reason
	}{
		{
			name: "first JWKS fetch 503 is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))
				return []Trust{a.trust("j")}, a.mint(t)
			},
			wantUnavail: []bool{true},
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "discovery 503 is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := discoveryServer(t, func(string) http.HandlerFunc { return statusHandler(http.StatusServiceUnavailable, nil) })
				return []Trust{discoveryTrust("d", srv)}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{true},
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "discovery 404 is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := discoveryServer(t, func(string) http.HandlerFunc { return statusHandler(http.StatusNotFound, nil) })
				return []Trust{discoveryTrust("n", srv)}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "discovery issuer mismatch is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
					return serveDiscovery("https://other.example", srvURL+"/jwks.json", nil)
				})
				return []Trust{discoveryTrust("m", srv)}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "first JWKS fetch 404 is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(statusHandler(http.StatusNotFound, nil))
				return []Trust{a.trust("j404")}, a.mint(t)
			},
			wantUnavail: []bool{true},
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "first JWKS body that does not parse is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) })
				return []Trust{a.trust("jbad")}, a.mint(t)
			},
			wantUnavail: []bool{true},
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "discovery certificate error is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := httptest.NewTLSServer(http.NotFoundHandler())
				t.Cleanup(srv.Close)
				return []Trust{discoveryTLSTrust("tls", srv)}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "JWKS certificate error is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := httptest.NewTLSServer(http.NotFoundHandler())
				t.Cleanup(srv.Close)
				tr := discoveryTLSTrust("tlsjwks", srv)
				tr.Config.JWKSURL = srv.URL + "/jwks.json"
				return []Trust{tr}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{true},
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "placeholder past NotAfter is stale",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := discoveryServer(t, func(string) http.HandlerFunc { return statusHandler(http.StatusServiceUnavailable, nil) })
				tr := discoveryTrust("s", srv)
				tr.NotAfter = notAfter
				return []Trust{tr}, key.mint(t, srv.URL)
			},
			opts:        []SetOption{WithClock(func() time.Time { return notAfter })},
			wantUnavail: []bool{true},
			wantCode:    CodeUnavailable, wantReason: ReasonTrustStale,
		},
		{
			name: "invalid config is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				tr := a.trust("bad")
				tr.Config.Audiences = nil
				return []Trust{tr}, a.mint(t)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "shared issuer is permanent for both trusts",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				return []Trust{a.trust("one"), a.trust("two")}, a.mint(t)
			},
			wantUnavail: []bool{false, false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "private IP on JWKS fetch is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				tr := a.trust("private")
				tr.Config.AllowPrivateIP = false
				return []Trust{tr}, a.mint(t)
			},
			wantUnavail: []bool{false},
			wantCause:   networking.ErrPrivateIPAddress,
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			trusts, token := tc.build(t)
			s, errs := NewTrustSet(context.Background(), trusts, tc.opts...)
			t.Cleanup(s.Close)

			require.Len(t, errs, len(tc.wantUnavail))
			for j := range errs {
				te := &errs[j]
				assert.Equal(t, trusts[j].ID, te.ID)
				if tc.wantUnavail[j] {
					assert.ErrorIs(t, te, ErrTrustUnavailable)
				} else {
					assert.NotErrorIs(t, te, ErrTrustUnavailable)
				}
			}
			if tc.wantCause != nil {
				require.Len(t, errs, 1)
				assert.ErrorIs(t, &errs[0], tc.wantCause)
			}

			_, err := s.Verify(context.Background(), token)
			requireAuthnError(t, err, tc.wantCode, tc.wantReason)

			if tc.wantCode == CodeUnavailable && tc.wantReason == ReasonKeysUnavailable {
				var ae *Error
				require.ErrorAs(t, err, &ae)
				assert.Equal(t, 5*time.Second, ae.RetryAfter())
				assert.Contains(t, err.Error(), trusts[0].ID)
				assert.NotContains(t, err.Error(), "http://", "error text must not leak the issuer URL: %v", err)
				assert.NotContains(t, err.Error(), "503", "error text must not leak the upstream status: %v", err)
			}
		})
	}
}

// TestTrustSetMixedTrusts checks that the report keeps input order when a
// placeholder, a permanent refusal and a healthy trust are mixed, and that the
// healthy trust still verifies.
func TestTrustSetMixedTrusts(t *testing.T) {
	t.Parallel()

	down := newTSIssuer(t)
	down.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))
	bad := newTSIssuer(t).trust("bad")
	bad.Config.Audiences = nil
	ok := newTSIssuer(t)

	s, errs := NewTrustSet(context.Background(), []Trust{down.trust("down"), bad, ok.trust("ok")})
	t.Cleanup(s.Close)

	require.Len(t, errs, 2)
	assert.Equal(t, "down", errs[0].ID)
	assert.ErrorIs(t, &errs[0], ErrTrustUnavailable)
	assert.Equal(t, "bad", errs[1].ID)
	assert.NotErrorIs(t, &errs[1], ErrTrustUnavailable)

	p, err := s.Verify(context.Background(), ok.mint(t))
	require.NoError(t, err)
	assert.Equal(t, "ok", p.Trust.ID)

	_, err = s.Verify(context.Background(), down.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
}

func TestTrustSetPlaceholderNeverFetches(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	key := mintRSA(t, "k1")
	srv := discoveryServer(t, func(string) http.HandlerFunc { return statusHandler(http.StatusServiceUnavailable, &hits) })
	// Discovery runs synchronously inside NewTrustSet and registers nothing
	// in the background, so the count is settled once it returns.
	s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("d", srv)})
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	baseline := hits.Load()
	require.Positive(t, baseline)

	token := key.mint(t, srv.URL)
	for range 5 {
		_, err := s.Verify(context.Background(), token)
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	}
	assert.Equal(t, baseline, hits.Load(), "Verify on a placeholder must not touch the server")
}

// TestTrustSetRebuildAfterRecovery checks that a placeholder never retries on
// its own, and that a new set built after the JWKS server recovers serves the trust.
func TestTrustSetRebuildAfterRecovery(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	a.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))
	trusts := []Trust{a.trust("a")}

	s1, errs := NewTrustSet(context.Background(), trusts)
	t.Cleanup(s1.Close)
	require.Len(t, errs, 1)
	require.ErrorIs(t, &errs[0], ErrTrustUnavailable)

	_, err := s1.Verify(context.Background(), a.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)

	a.js.setOverride(nil)

	_, err = s1.Verify(context.Background(), a.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)

	s2, errs := NewTrustSet(context.Background(), trusts)
	t.Cleanup(s2.Close)
	require.Empty(t, errs)

	p, err := s2.Verify(context.Background(), a.mint(t))
	require.NoError(t, err)
	assert.Equal(t, "a", p.Trust.ID)
}

// TestTrustSetNoPlaceholderWithoutIO checks that a KeyProvider trust whose
// discovery is down and a ProviderOnly trust build without error, so neither
// is ever a placeholder.
func TestTrustSetNoPlaceholderWithoutIO(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "np-1")
	kp := &fakeKeyProvider{keys: []PublicKey{{KeyID: "np-1", Key: key.priv.Public()}}}

	srv := discoveryServer(t, func(string) http.HandlerFunc { return statusHandler(http.StatusServiceUnavailable, nil) })
	withProvider := discoveryTrust("kp", srv)
	withProvider.Config.KeyProvider = kp

	po := Trust{ID: "po", Config: testDiscoveryConfig("https://po.example.com")}
	po.Config.KeyProvider = kp
	po.Config.AllowPrivateIP = false
	po.Config.ProviderOnly = true

	s, errs := NewTrustSet(context.Background(), []Trust{withProvider, po})
	t.Cleanup(s.Close)
	require.Empty(t, errs)

	_, err := s.Verify(context.Background(), key.mint(t, "https://po.example.com"))
	require.NoError(t, err)
}
