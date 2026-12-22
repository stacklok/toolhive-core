// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwa"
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
	status := func(code int) error {
		return &httpStatusError{
			code: code,
			err:  fmt.Errorf("authn: OIDC discovery endpoint %s returned status %d", discoveryURL, code),
		}
	}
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
		{"JWKS status 503 wrapped", fmt.Errorf("authn: failed to fetch JWKS: %w", &httpStatusError{code: 503, err: httprc.ErrUnexpectedStatusCode()}), true},
		{"JWKS status 404 wrapped", fmt.Errorf("authn: failed to fetch JWKS: %w", &httpStatusError{code: 404, err: httprc.ErrUnexpectedStatusCode()}), false},
		{"JWKS transformer failure", fmt.Errorf("authn: failed to fetch JWKS: %w", httprc.ErrTransformerFailed()), false},
		{"private IP", &url.Error{Op: "Get", URL: "x", Err: &net.OpError{Op: "dial", Err: networking.ErrPrivateIPAddress}}, false},
		{"redirect refused sentinel", &url.Error{Err: fmt.Errorf("blocked: %w", networking.ErrRedirectRefused)}, false},
		{"redirect refused typed", &url.Error{Err: &errRedirectRefused{target: "x"}}, false},
		{"url error deadline", &url.Error{Err: context.DeadlineExceeded}, true},
		{"transport EOF", wrapRetry(&url.Error{Err: io.EOF}), true},
		{"transport unexpected EOF", wrapRetry(&url.Error{Err: io.ErrUnexpectedEOF}), true},
		{"body EOF", wrapRetry(io.EOF), false},
		{"body unexpected EOF", wrapRetry(io.ErrUnexpectedEOF), false},
		{"context canceled", context.Canceled, true},
		{"timeout net.Error", timeoutNetError{}, true},
		{"op error conn refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		{"dns error", &net.DNSError{}, true},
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

func TestHTTPStatusError(t *testing.T) {
	t.Parallel()

	cause := fmt.Errorf("authn: OIDC discovery endpoint https://i/.well-known/openid-configuration returned status 503: %w", httprc.ErrUnexpectedStatusCode())
	err := &httpStatusError{code: 503, err: cause}
	assert.Equal(t, cause.Error(), err.Error())
	assert.ErrorIs(t, err, httprc.ErrUnexpectedStatusCode())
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

// switchableDiscoveryServer serves 503 on discovery while down is true, and
// serves valid discovery + JWKS once down is cleared. Discovery runs
// synchronously and registers no background httprc worker on 503, so request
// counts are settled as soon as construction or a failed retry returns.
func switchableDiscoveryServer(t *testing.T, key rsaPair) (srv *httptest.Server, down *atomic.Bool, hits *atomic.Int32) {
	t.Helper()
	jwksDoc := marshalJWKS(t, key.jwk)
	down = new(atomic.Bool)
	down.Store(true)
	hits = new(atomic.Int32)
	srv = discoveryServer(t, func(srvURL string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path == oidcDiscoveryPath {
				if down.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksDoc)
		}
	})
	return srv, down, hits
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
			wantCause:   httprc.ErrUnexpectedStatusCode(),
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "first JWKS fetch 429 is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(statusHandler(http.StatusTooManyRequests, nil))
				return []Trust{a.trust("j429")}, a.mint(t)
			},
			wantUnavail: []bool{true},
			wantCause:   httprc.ErrUnexpectedStatusCode(),
			wantCode:    CodeUnavailable, wantReason: ReasonKeysUnavailable,
		},
		{
			name: "first JWKS fetch 408 is a placeholder",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(statusHandler(http.StatusRequestTimeout, nil))
				return []Trust{a.trust("j408")}, a.mint(t)
			},
			wantUnavail: []bool{true},
			wantCause:   httprc.ErrUnexpectedStatusCode(),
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
			name: "first JWKS fetch 404 is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(statusHandler(http.StatusNotFound, nil))
				return []Trust{a.trust("j404")}, a.mint(t)
			},
			wantUnavail: []bool{false},
			wantCause:   httprc.ErrUnexpectedStatusCode(),
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "discovery 503 retry followed by JWKS 404 is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				var discHits atomic.Int32
				srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
					return func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == oidcDiscoveryPath {
							if discHits.Add(1) == 1 {
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
							serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
							return
						}
						w.WriteHeader(http.StatusNotFound)
					}
				})
				return []Trust{discoveryTrust("disc503-jwks404", srv)}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{false},
			wantCause:   httprc.ErrUnexpectedStatusCode(),
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "first JWKS body that does not parse is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				a := newTSIssuer(t)
				a.js.setOverride(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) })
				return []Trust{a.trust("jbad")}, a.mint(t)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "discovery certificate error is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := httptest.NewTLSServer(http.NotFoundHandler())
				t.Cleanup(srv.Close)
				return []Trust{discoveryTrust("tls", srv)}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
		},
		{
			name: "JWKS certificate error is permanent",
			build: func(t *testing.T) ([]Trust, string) {
				t.Helper()
				srv := httptest.NewTLSServer(http.NotFoundHandler())
				t.Cleanup(srv.Close)
				tr := discoveryTrust("tlsjwks", srv)
				tr.Config.JWKSURL = srv.URL + "/jwks.json"
				return []Trust{tr}, key.mint(t, srv.URL)
			},
			wantUnavail: []bool{false},
			wantCode:    CodeInvalidToken, wantReason: ReasonUnknownIssuer,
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

// TestTrustSetBuildEOF distinguishes a dropped connection from an invalid
// response body on both construction fetch paths.
func TestTrustSetBuildEOF(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	for _, phase := range []string{"discovery", "initial JWKS"} {
		for _, tc := range []struct {
			name string
			body string
			drop bool
		}{
			{name: "connection closed before response", drop: true},
			{name: "empty 200 OK body"},
			{name: "truncated 200 OK body", body: `{"keys":[`},
		} {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if tc.drop {
						// net/http closes the connection without sending headers.
						panic(http.ErrAbortHandler)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, tc.body)
				}))
				t.Cleanup(srv.Close)
				trust := discoveryTrust("eof", srv)
				if phase == "initial JWKS" {
					trust.Config.JWKSURL = srv.URL + "/jwks.json"
				}

				set, errs := NewTrustSet(context.Background(), []Trust{trust})
				t.Cleanup(set.Close)
				require.Len(t, errs, 1)
				_, err := set.Verify(context.Background(), key.mint(t, srv.URL))
				if tc.drop {
					var urlErr *url.Error
					require.ErrorAs(t, &errs[0], &urlErr)
					assert.ErrorIs(t, urlErr, io.EOF)
					assert.ErrorIs(t, &errs[0], ErrTrustUnavailable)
					requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
				} else {
					assert.NotErrorIs(t, &errs[0], ErrTrustUnavailable)
					requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownIssuer)
				}
			})
		}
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

func TestTrustSetRetryUnavailableRecoversWithoutDisturbingHealthy(t *testing.T) {
	t.Parallel()

	healthy := newTSIssuer(t)
	down := newTSIssuer(t)
	down.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))

	downTrust := down.trust("down")
	downTrust.Tag = "down-tag"

	s, errs := NewTrustSet(context.Background(), []Trust{healthy.trust("healthy"), downTrust})
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	require.Equal(t, "down", errs[0].ID)
	require.ErrorIs(t, &errs[0], ErrTrustUnavailable)

	healthy.js.settle(t)
	healthyHitsBefore := healthy.js.hits.Load()

	// Placeholder still fails until recovered.
	_, err := s.Verify(context.Background(), down.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)

	// Recover the down issuer and retry placeholders.
	down.js.setOverride(nil)
	retryErrs := s.RetryUnavailable(context.Background())
	require.Empty(t, retryErrs)

	assert.Equal(t, healthyHitsBefore, healthy.js.hits.Load(),
		"RetryUnavailable must not disturb healthy trusts")

	p, err := s.Verify(context.Background(), down.mint(t))
	require.NoError(t, err)
	assert.Equal(t, TrustRef{ID: "down", Issuer: down.url(), Tag: "down-tag"}, p.Trust)
	assert.Equal(t, testSubject, p.Subject)

	p, err = s.Verify(context.Background(), healthy.mint(t))
	require.NoError(t, err)
	assert.Equal(t, "healthy", p.Trust.ID)

	// A subsequent RetryUnavailable is a no-op once every placeholder is healthy.
	down.js.settle(t)
	downHits := down.js.hits.Load()
	assert.Empty(t, s.RetryUnavailable(context.Background()))
	assert.Equal(t, downHits, down.js.hits.Load())
}

func TestTrustSetRetryUnavailableFailureModes(t *testing.T) {
	t.Parallel()

	t.Run("permanent error stays placeholder and can later recover", func(t *testing.T) {
		t.Parallel()

		a := newTSIssuer(t)
		a.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))

		s, errs := NewTrustSet(context.Background(), []Trust{a.trust("a")})
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)
		require.ErrorIs(t, &errs[0], ErrTrustUnavailable)

		// Upstream shifts to HTTP 404 (permanent): RetryUnavailable reports it
		// without ErrTrustUnavailable, while Verify keeps returning CodeUnavailable
		// rather than falling through as ReasonUnknownIssuer.
		a.js.setOverride(statusHandler(http.StatusNotFound, nil))
		retryErrs := s.RetryUnavailable(context.Background())
		require.Len(t, retryErrs, 1)
		assert.Equal(t, "a", retryErrs[0].ID)
		assert.NotErrorIs(t, &retryErrs[0], ErrTrustUnavailable)

		_, err := s.Verify(context.Background(), a.mint(t))
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)

		// Upstream recovers: a subsequent retry promotes the placeholder.
		a.js.setOverride(nil)
		require.Empty(t, s.RetryUnavailable(context.Background()))

		p, err := s.Verify(context.Background(), a.mint(t))
		require.NoError(t, err)
		assert.Equal(t, "a", p.Trust.ID)
	})

	t.Run("preserves input order across multiple placeholders", func(t *testing.T) {
		t.Parallel()

		first := newTSIssuer(t)
		second := newTSIssuer(t)
		first.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))
		second.js.setOverride(statusHandler(http.StatusServiceUnavailable, nil))

		s, errs := NewTrustSet(context.Background(), []Trust{first.trust("first"), second.trust("second")})
		t.Cleanup(s.Close)
		require.Len(t, errs, 2)

		retryErrs := s.RetryUnavailable(context.Background())
		require.Len(t, retryErrs, 2)
		assert.Equal(t, "first", retryErrs[0].ID)
		assert.Equal(t, "second", retryErrs[1].ID)
		assert.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
		assert.ErrorIs(t, &retryErrs[1], ErrTrustUnavailable)
	})

	t.Run("stale placeholder is not rebuilt", func(t *testing.T) {
		t.Parallel()

		key := mintRSA(t, "stale-1")
		srv, _, hits := switchableDiscoveryServer(t, key)
		now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
		tr := discoveryTrust("stale", srv)
		tr.NotAfter = now.Add(time.Minute)

		var mu sync.Mutex
		cur := now
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}

		s, errs := NewTrustSet(context.Background(), []Trust{tr}, WithClock(clock))
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)

		before := hits.Load()
		mu.Lock()
		cur = tr.NotAfter
		mu.Unlock()

		retryErrs := s.RetryUnavailable(context.Background())
		require.Len(t, retryErrs, 1)
		assert.Equal(t, "stale", retryErrs[0].ID)
		assert.NotErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
		assert.Equal(t, before, hits.Load(), "stale placeholder must not fetch on retry")

		_, err := s.Verify(context.Background(), key.mint(t, srv.URL))
		requireAuthnError(t, err, CodeUnavailable, ReasonTrustStale)
	})

	t.Run("closed set and canceled ctx report ErrTrustUnavailable without fetching", func(t *testing.T) {
		t.Parallel()

		key := mintRSA(t, "cc-1")
		srv, _, hits := switchableDiscoveryServer(t, key)

		s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("a", srv)})
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)
		before := hits.Load()

		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		retryErrs := s.RetryUnavailable(canceled)
		require.Len(t, retryErrs, 1)
		assert.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
		assert.Equal(t, before, hits.Load())

		s.Close()
		retryErrs = s.RetryUnavailable(context.Background())
		require.Len(t, retryErrs, 1)
		assert.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
		assert.Equal(t, before, hits.Load())
	})

	t.Run("set without placeholders is a no-op", func(t *testing.T) {
		t.Parallel()

		a := newTSIssuer(t)
		s := newSet(t, []Trust{a.trust("a")})
		assert.Nil(t, s.RetryUnavailable(context.Background()))
	})
}

func TestTrustSetWithUnavailableRetryCooldown(t *testing.T) {
	t.Parallel()

	downKey := mintRSA(t, "down-1")
	downSrv, downFlag, hits := switchableDiscoveryServer(t, downKey)
	healthy := newTSIssuer(t)

	var clockMu sync.Mutex
	cur := time.Now()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		cur = cur.Add(d)
		clockMu.Unlock()
	}

	const cooldown = 30 * time.Second
	downTrust := discoveryTrust("down", downSrv)
	downTrust.Tag = "recovered-tag"

	s, errs := NewTrustSet(context.Background(), []Trust{healthy.trust("healthy"), downTrust},
		WithClock(clock), WithUnavailableRetry(cooldown))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	require.ErrorIs(t, &errs[0], ErrTrustUnavailable)

	healthy.js.settle(t)
	healthyHitsBefore := healthy.js.hits.Load()
	baseline := hits.Load()
	require.Positive(t, baseline)

	// Within cooldown: Verify does not fetch.
	advance(cooldown / 2)
	_, err := s.Verify(context.Background(), downKey.mint(t, downSrv.URL))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	assert.Equal(t, baseline, hits.Load(), "Verify within cooldown must not fetch")

	// At cooldown while still down: Verify attempts once and resets cooldown.
	advance(cooldown / 2)
	_, err = s.Verify(context.Background(), downKey.mint(t, downSrv.URL))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	afterFirstRetry := hits.Load()
	assert.Greater(t, afterFirstRetry, baseline)

	// Immediately after failed retry: still inside new cooldown, even if server recovers.
	downFlag.Store(false)
	advance(cooldown / 2)
	_, err = s.Verify(context.Background(), downKey.mint(t, downSrv.URL))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	assert.Equal(t, afterFirstRetry, hits.Load(), "failed retry must reset cooldown")

	// Once cooldown elapses again: Verify promotes placeholder and validates on the same call.
	advance(cooldown / 2)
	p, err := s.Verify(context.Background(), downKey.mint(t, downSrv.URL))
	require.NoError(t, err)
	assert.Equal(t, TrustRef{ID: "down", Issuer: downSrv.URL, Tag: "recovered-tag"}, p.Trust)
	assert.Equal(t, testSubject, p.Subject)
	assert.Equal(t, healthyHitsBefore, healthy.js.hits.Load(), "healthy trust must not be disturbed")
}

func TestTrustSetWithUnavailableRetryNonPositiveDisablesRetry(t *testing.T) {
	t.Parallel()

	for _, d := range []time.Duration{0, -time.Second} {
		t.Run(d.String(), func(t *testing.T) {
			t.Parallel()

			key := mintRSA(t, "np-1")
			srv, downFlag, hits := switchableDiscoveryServer(t, key)

			s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("a", srv)}, WithUnavailableRetry(d))
			t.Cleanup(s.Close)
			require.Len(t, errs, 1)
			baseline := hits.Load()

			downFlag.Store(false)
			_, err := s.Verify(context.Background(), key.mint(t, srv.URL))
			requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
			assert.Equal(t, baseline, hits.Load())
		})
	}
}

func TestTrustSetWithUnavailableRetryPreCanceledStartup(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	preCanceled, cancel := context.WithCancel(context.Background())
	cancel()

	// Pre-canceled construction installs a placeholder with zero network I/O and
	// no cooldown penalty, so the first Verify builds and validates immediately.
	s, errs := NewTrustSet(preCanceled, []Trust{a.trust("lazy")}, WithUnavailableRetry(time.Minute))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	require.ErrorIs(t, &errs[0], ErrTrustUnavailable)
	assert.Zero(t, a.js.hits.Load(), "pre-canceled startup must not fetch")

	p, err := s.Verify(context.Background(), a.mint(t))
	require.NoError(t, err)
	assert.Equal(t, "lazy", p.Trust.ID)
	assert.Positive(t, a.js.hits.Load())
}

func TestTrustSetWithUnavailableRetrySingleFlightAndDisconnect(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	jwksDoc := marshalJWKS(t, key.jwk)

	var discHits atomic.Int32
	var phase atomic.Int32 // 0: 503, 1: block discovery until release, 2: serve discovery
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce, releaseOnce sync.Once
	releaseDisc := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseDisc)

	srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == oidcDiscoveryPath {
				switch phase.Load() {
				case 0:
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case 1:
					discHits.Add(1)
					startOnce.Do(func() { close(started) })
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksDoc)
		}
	})

	var clockMu sync.Mutex
	cur := time.Now()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	const cooldown = 10 * time.Second
	s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("a", srv)},
		WithClock(clock), WithUnavailableRetry(cooldown))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)

	phase.Store(1)
	clockMu.Lock()
	cur = cur.Add(cooldown)
	clockMu.Unlock()

	token := key.mint(t, srv.URL)
	reqCtx, cancelReq := context.WithCancel(context.Background())

	// Request 1 starts the rebuild, then disconnects early.
	firstDone := make(chan error, 1)
	go func() {
		_, err := s.Verify(reqCtx, token)
		firstDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for automatic discovery to start")
	}

	// Concurrent Request 2 fails fast without launching a second rebuild.
	_, err := s.Verify(context.Background(), token)
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	assert.Equal(t, int32(1), discHits.Load(), "concurrent Verify must not start a parallel rebuild")

	// Cancel Request 1 mid-rebuild: it unblocks immediately while the rebuild
	// finishes on the TrustSet lifetime context and promotes the trust.
	cancelReq()
	select {
	case err = <-firstDone:
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for canceled Verify to return")
	}
	phase.Store(2)
	releaseDisc()

	require.Eventually(t, func() bool {
		p, err := s.Verify(context.Background(), token)
		return err == nil && p.Trust.ID == "a"
	}, 5*time.Second, 10*time.Millisecond, "rebuild must complete despite triggering client disconnect")
	assert.Equal(t, int32(1), discHits.Load(), "single rebuild must have served recovery")
}

func TestTrustSetRetryUnavailableRespectsCancelWhileRebuildBlocked(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	jwksDoc := marshalJWKS(t, key.jwk)

	var phase atomic.Int32 // 0: 503, 1: block discovery, 2: serve discovery
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce, releaseOnce sync.Once
	releaseDisc := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseDisc)

	srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == oidcDiscoveryPath {
				switch phase.Load() {
				case 0:
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case 1:
					startOnce.Do(func() { close(started) })
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksDoc)
		}
	})

	var clockMu sync.Mutex
	cur := time.Now()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	const cooldown = 10 * time.Second
	s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("blocked", srv)},
		WithClock(clock), WithUnavailableRetry(cooldown))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)

	phase.Store(1)
	clockMu.Lock()
	cur = cur.Add(cooldown)
	clockMu.Unlock()

	token := key.mint(t, srv.URL)
	verifyDone := make(chan error, 1)
	go func() {
		_, err := s.Verify(context.Background(), token)
		verifyDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for automatic discovery to start")
	}

	// RetryUnavailable with a short deadline must return promptly while the
	// automatic rebuild is still blocked on discovery.
	retryCtx, cancelRetry := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelRetry()
	retryErrs := s.RetryUnavailable(retryCtx)
	require.Len(t, retryErrs, 1)
	assert.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
	assert.ErrorIs(t, &retryErrs[0], context.DeadlineExceeded)

	// Releasing discovery lets the automatic rebuild finish and promote the trust.
	phase.Store(2)
	releaseDisc()
	select {
	case err := <-verifyDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for Verify to finish after release")
	}
}

type trackingCloseIdleTransport struct {
	base   http.RoundTripper
	closed atomic.Int32
}

func (t *trackingCloseIdleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(req)
}

func (t *trackingCloseIdleTransport) CloseIdleConnections() {
	t.closed.Add(1)
}

func TestTrustSetFailedRebuildsReleaseIdleConnections(t *testing.T) {
	t.Parallel()

	t.Run("internally owned clients release idle connections on repeated failures", func(t *testing.T) {
		t.Parallel()

		var openConns atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// Empty 503 response leaves a keep-alive connection idle immediately.
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				openConns.Add(1)
			case http.StateClosed, http.StateHijacked:
				openConns.Add(-1)
			case http.StateActive, http.StateIdle:
			}
		}
		srv.Start()
		t.Cleanup(srv.Close)

		tr := discoveryTrust("leak-check", srv)
		tr.Config.JWKSURL = srv.URL + "/jwks.json"
		tr.Config.AllowPrivateIP = true

		s, errs := NewTrustSet(context.Background(), []Trust{tr})
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)
		require.ErrorIs(t, &errs[0], ErrTrustUnavailable)

		for range 12 {
			retryErrs := s.RetryUnavailable(context.Background())
			require.Len(t, retryErrs, 1)
			require.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
		}

		require.Eventually(t, func() bool {
			return openConns.Load() == 0
		}, 5*time.Second, 10*time.Millisecond, "failed rebuilds must not leave idle connections open")
	})

	t.Run("caller-supplied HTTP client is never closed on failed rebuild", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)

		rt := &trackingCloseIdleTransport{base: srv.Client().Transport}
		sharedClient := &http.Client{Transport: rt}

		tr := discoveryTrust("shared-client", srv)
		tr.Config.JWKSURL = srv.URL + "/jwks.json"
		tr.Config.HTTPClient = sharedClient

		s, errs := NewTrustSet(context.Background(), []Trust{tr})
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)
		require.Len(t, s.RetryUnavailable(context.Background()), 1)
		assert.Zero(t, rt.closed.Load(), "caller-owned shared transport must not have idle connections closed")
	})
}

func TestTrustSetWithUnavailableRetryRejectsDisallowedAlgBeforeRecovery(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "alg-1")
	srv, downFlag, hits := switchableDiscoveryServer(t, key)

	var clockMu sync.Mutex
	cur := time.Now()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	const cooldown = 10 * time.Second
	tr := discoveryTrust("restricted", srv)
	tr.Config.Algs = []string{testAlgRS256}

	s, errs := NewTrustSet(context.Background(), []Trust{tr},
		WithClock(clock), WithUnavailableRetry(cooldown))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	baseline := hits.Load()
	require.Positive(t, baseline)

	// Recover the upstream and advance past cooldown so any triggered rebuild
	// would hit the server and succeed.
	downFlag.Store(false)
	clockMu.Lock()
	cur = cur.Add(cooldown)
	clockMu.Unlock()

	rawToken := func(headerJSON string) string {
		enc := base64.RawURLEncoding
		payload := fmt.Sprintf(`{%q:%q,%q:"sub-1"}`, claimIss, srv.URL, claimSub)
		return enc.EncodeToString([]byte(headerJSON)) + "." + enc.EncodeToString([]byte(payload)) + ".sig"
	}

	cases := []struct {
		name   string
		header string
	}{
		{"missing alg", `{"typ":"JWT"}`},
		{"globally prohibited HS256", fmt.Sprintf(`{"alg":%q}`, jwa.HS256().String())},
		{"globally prohibited none", fmt.Sprintf(`{"alg":%q}`, jwa.NoSignature().String())},
		{"alg excluded by Config.Algs", fmt.Sprintf(`{"alg":%q}`, testAlgES256)},
	}

	for _, tc := range cases {
		_, err := s.Verify(context.Background(), rawToken(tc.header))
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnsupportedAlg)
		assert.Equal(t, baseline, hits.Load(), "%s must not trigger placeholder recovery", tc.name)
	}

	// A token with an allowed alg still triggers recovery and succeeds.
	p, err := s.Verify(context.Background(), key.mint(t, srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "restricted", p.Trust.ID)
	assert.Greater(t, hits.Load(), baseline)
}

func TestTrustSetWithUnavailableRetryRechecksNotAfterAfterRecovery(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	jwksDoc := marshalJWKS(t, key.jwk)

	startTime := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := startTime.Add(15 * time.Second)
	const cooldown = 10 * time.Second

	var clockMu sync.Mutex
	cur := startTime
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	var phase atomic.Int32 // 0: 503, 1: advance clock past NotAfter and serve discovery
	srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == oidcDiscoveryPath {
				if phase.Load() == 0 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				// Advance the clock across NotAfter during discovery.
				clockMu.Lock()
				cur = notAfter
				clockMu.Unlock()
				serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksDoc)
		}
	})

	tr := discoveryTrust("expiring", srv)
	tr.NotAfter = notAfter

	s, errs := NewTrustSet(context.Background(), []Trust{tr},
		WithClock(clock), WithUnavailableRetry(cooldown))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)

	// Elapse cooldown while still before NotAfter, then recover during Verify.
	phase.Store(1)
	clockMu.Lock()
	cur = startTime.Add(cooldown)
	clockMu.Unlock()

	_, err := s.Verify(context.Background(), key.mint(t, srv.URL))
	requireAuthnError(t, err, CodeUnavailable, ReasonTrustStale)
}

type recordingTransport struct {
	attempts atomic.Int32
}

func (rt *recordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	rt.attempts.Add(1)
	return nil, errors.New("unexpected network call on pre-canceled context")
}

func TestTrustSetPreCanceledStartupZeroTransportCalls(t *testing.T) {
	t.Parallel()

	rt := &recordingTransport{}
	client := &http.Client{Transport: rt}

	discCfg := testDiscoveryConfig("https://disc.example.com")
	discCfg.HTTPClient = client
	discTrust := Trust{ID: "disc", Config: discCfg}

	jwksCfg := testDiscoveryConfig("https://jwks.example.com")
	jwksCfg.JWKSURL = "https://jwks.example.com/jwks.json"
	jwksCfg.HTTPClient = client
	jwksTrust := Trust{ID: "jwks", Config: jwksCfg}

	key := mintRSA(t, "po-1")
	kp := staticKeyProvider{{KeyID: "po-1", Key: key.priv.Public()}}

	hybridJWKSCfg := testDiscoveryConfig("https://hybrid-jwks.example.com")
	hybridJWKSCfg.JWKSURL = "https://hybrid-jwks.example.com/jwks.json"
	hybridJWKSCfg.HTTPClient = client
	hybridJWKSCfg.KeyProvider = kp
	hybridJWKSTrust := Trust{ID: "hybrid-jwks", Config: hybridJWKSCfg}

	hybridDiscCfg := testDiscoveryConfig("https://hybrid-disc.example.com")
	hybridDiscCfg.HTTPClient = client
	hybridDiscCfg.KeyProvider = kp
	hybridDiscTrust := Trust{ID: "hybrid-disc", Config: hybridDiscCfg}

	poTrust := providerTrust("po", "https://po.example.com", key)

	preCanceled, cancel := context.WithCancel(context.Background())
	cancel()

	s, errs := NewTrustSet(preCanceled, []Trust{
		discTrust, jwksTrust, hybridJWKSTrust, hybridDiscTrust, poTrust,
	}, WithUnavailableRetry(time.Minute))
	t.Cleanup(s.Close)

	assert.Zero(t, rt.attempts.Load(), "pre-canceled NewTrustSet must make zero transport calls")
	require.Len(t, errs, 2)
	assert.Equal(t, "disc", errs[0].ID)
	assert.ErrorIs(t, &errs[0], ErrTrustUnavailable)
	assert.Equal(t, "jwks", errs[1].ID)
	assert.ErrorIs(t, &errs[1], ErrTrustUnavailable)

	// ProviderOnly and hybrid KeyProvider trusts built cleanly and verify tokens
	// without touching the transport.
	for _, tc := range []struct {
		id  string
		iss string
	}{
		{"hybrid-jwks", "https://hybrid-jwks.example.com"},
		{"hybrid-disc", "https://hybrid-disc.example.com"},
		{"po", "https://po.example.com"},
	} {
		p, err := s.Verify(context.Background(), key.mint(t, tc.iss))
		require.NoError(t, err, "trust %s should verify via KeyProvider", tc.id)
		assert.Equal(t, tc.id, p.Trust.ID)
	}
	assert.Zero(t, rt.attempts.Load(), "provider verification must make zero transport calls")
}

func TestTrustSetWithUnavailableRetryStalePlaceholderNeverFetches(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "stale-retry-1")
	srv, _, hits := switchableDiscoveryServer(t, key)
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	tr := discoveryTrust("stale", srv)
	tr.NotAfter = now.Add(time.Minute)

	var clockMu sync.Mutex
	cur := now
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	s, errs := NewTrustSet(context.Background(), []Trust{tr},
		WithClock(clock), WithUnavailableRetry(10*time.Second))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	baseline := hits.Load()

	clockMu.Lock()
	cur = tr.NotAfter
	clockMu.Unlock()

	_, err := s.Verify(context.Background(), key.mint(t, srv.URL))
	requireAuthnError(t, err, CodeUnavailable, ReasonTrustStale)
	assert.Equal(t, baseline, hits.Load(), "stale placeholder must never trigger retry")
}

func TestTrustSetPreCanceledHybridRecoversJWKSFallbackOnProviderMiss(t *testing.T) {
	t.Parallel()

	t.Run("explicit JWKSURL", func(t *testing.T) {
		t.Parallel()

		provKey := mintRSA(t, "prov-1")
		jwksOnly := mintRSA(t, "jwks-only")
		js := newJWKSServer(t, jwksOnly.jwk)

		cfg := testDiscoveryConfig(js.srv.URL)
		cfg.JWKSURL = js.srv.URL
		cfg.KeyProvider = staticKeyProvider{{KeyID: "prov-1", Key: provKey.priv.Public()}}
		tr := Trust{ID: "hybrid-jwks-fallback", Config: cfg}

		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()

		s, errs := NewTrustSet(preCanceled, []Trust{tr})
		t.Cleanup(s.Close)
		require.Empty(t, errs)
		assert.Zero(t, js.hits.Load(), "pre-canceled hybrid startup must make zero JWKS requests")

		// Provider hit works with zero network I/O.
		p, err := s.Verify(context.Background(), provKey.mint(t, js.srv.URL))
		require.NoError(t, err)
		assert.Equal(t, KeySourceProvider, p.Verification.KeySource)
		assert.Zero(t, js.hits.Load(), "provider hit must not trigger deferred JWKS init")

		// Provider miss lazily initializes JWKS fallback and verifies the JWKS-only key.
		p, err = s.Verify(context.Background(), jwksOnly.mint(t, js.srv.URL))
		require.NoError(t, err)
		assert.Equal(t, "hybrid-jwks-fallback", p.Trust.ID)
		assert.Equal(t, KeySourceJWKS, p.Verification.KeySource)
		assert.Positive(t, js.hits.Load())
	})

	t.Run("OIDC discovery", func(t *testing.T) {
		t.Parallel()

		provKey := mintRSA(t, "prov-disc-1")
		jwksOnly := mintRSA(t, "jwks-disc-only")
		srv, downFlag, hits := switchableDiscoveryServer(t, jwksOnly)
		downFlag.Store(false)

		tr := discoveryTrust("hybrid-disc-fallback", srv)
		tr.Config.KeyProvider = staticKeyProvider{{KeyID: "prov-disc-1", Key: provKey.priv.Public()}}

		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()

		s, errs := NewTrustSet(preCanceled, []Trust{tr})
		t.Cleanup(s.Close)
		require.Empty(t, errs)
		assert.Zero(t, hits.Load(), "pre-canceled hybrid discovery startup must make zero requests")

		// Provider hit works with zero network I/O.
		p, err := s.Verify(context.Background(), provKey.mint(t, srv.URL))
		require.NoError(t, err)
		assert.Equal(t, KeySourceProvider, p.Verification.KeySource)
		assert.Zero(t, hits.Load(), "provider hit must not trigger deferred discovery")

		// Provider miss lazily runs discovery + JWKS setup and verifies the JWKS-only key.
		p, err = s.Verify(context.Background(), jwksOnly.mint(t, srv.URL))
		require.NoError(t, err)
		assert.Equal(t, "hybrid-disc-fallback", p.Trust.ID)
		assert.Equal(t, KeySourceJWKS, p.Verification.KeySource)
		assert.Positive(t, hits.Load())
	})

	t.Run("OIDC discovery canceled in flight", func(t *testing.T) {
		t.Parallel()

		provKey := mintRSA(t, "prov-inflight-1")
		jwksOnly := mintRSA(t, "jwks-inflight-only")
		jwksDoc := marshalJWKS(t, jwksOnly.jwk)

		var block atomic.Bool
		block.Store(true)
		started := make(chan struct{})
		var startOnce sync.Once

		srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == oidcDiscoveryPath {
					if block.Load() {
						startOnce.Do(func() { close(started) })
						<-r.Context().Done()
						return
					}
					serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jwksDoc)
			}
		})

		tr := discoveryTrust("hybrid-inflight", srv)
		tr.Config.KeyProvider = staticKeyProvider{{KeyID: "prov-inflight-1", Key: provKey.priv.Public()}}

		buildCtx, cancelBuild := context.WithCancel(context.Background())
		defer cancelBuild()
		go func() {
			select {
			case <-started:
				cancelBuild()
			case <-time.After(5 * time.Second):
				cancelBuild()
			}
		}()

		s, errs := NewTrustSet(buildCtx, []Trust{tr})
		t.Cleanup(s.Close)
		require.Empty(t, errs)

		// Unblock discovery; a subsequent provider miss must recover JWKS fallback.
		block.Store(false)
		p, err := s.Verify(context.Background(), jwksOnly.mint(t, srv.URL))
		require.NoError(t, err)
		assert.Equal(t, "hybrid-inflight", p.Trust.ID)
		assert.Equal(t, KeySourceJWKS, p.Verification.KeySource)
	})

	t.Run("canceled deferred fetch with MaxJWKSStaleness returns promptly", func(t *testing.T) {
		t.Parallel()

		provKey := mintRSA(t, "prov-stale-1")
		jwksOnly := mintRSA(t, "jwks-stale-only")
		js := newJWKSServer(t, jwksOnly.jwk)

		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseJWKS := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(releaseJWKS)

		js.setOverride(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
				w.WriteHeader(http.StatusServiceUnavailable)
			case <-r.Context().Done():
			}
		})

		cfg := testDiscoveryConfig(js.srv.URL)
		cfg.JWKSURL = js.srv.URL
		cfg.MaxJWKSStaleness = time.Minute
		cfg.KeyProvider = staticKeyProvider{{KeyID: "prov-stale-1", Key: provKey.priv.Public()}}
		tr := Trust{ID: "hybrid-stale", Config: cfg}

		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()

		s, errs := NewTrustSet(preCanceled, []Trust{tr})
		t.Cleanup(s.Close)
		require.Empty(t, errs)

		reqCtx, cancelReq := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancelReq()

		start := time.Now()
		_, err := s.Verify(reqCtx, jwksOnly.mint(t, js.srv.URL))
		elapsed := time.Since(start)
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
		assert.Less(t, elapsed, 2*time.Second, "canceled deferred fetch must not block in jwksFresh")

		// Once JWKS recovers, a later Verify succeeds via the registered cache.
		js.setOverride(nil)
		releaseJWKS()
		require.Eventually(t, func() bool {
			p, verifyErr := s.Verify(context.Background(), jwksOnly.mint(t, js.srv.URL))
			return verifyErr == nil && p.Verification.KeySource == KeySourceJWKS
		}, 5*time.Second, 20*time.Millisecond)
	})

	t.Run("repeated client disconnects do not bypass deferred discovery throttling", func(t *testing.T) {
		t.Parallel()

		provKey := mintRSA(t, "prov-throttle-1")
		jwksOnly := mintRSA(t, "jwks-throttle-only")

		var discHits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		var startOnce, releaseOnce sync.Once
		releaseDisc := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(releaseDisc)

		srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == oidcDiscoveryPath {
					discHits.Add(1)
					startOnce.Do(func() { close(started) })
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					// Return a non-transient bad discovery doc so the single
					// discovery attempt completes immediately without 3 retries.
					serveDiscovery("https://wrong-issuer.example", srvURL+"/jwks.json", nil)(w, r)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}
		})

		tr := discoveryTrust("hybrid-throttle", srv)
		tr.Config.KeyProvider = staticKeyProvider{{KeyID: "prov-throttle-1", Key: provKey.priv.Public()}}

		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()

		s, errs := NewTrustSet(preCanceled, []Trust{tr})
		t.Cleanup(s.Close)
		require.Empty(t, errs)

		token := jwksOnly.mint(t, srv.URL)

		// Caller 1 triggers shared discovery and disconnects early.
		req1Ctx, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel1()
		_, err := s.Verify(req1Ctx, token)
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)

		select {
		case <-started:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "timed out waiting for deferred discovery to start")
		}

		// Caller 2 disconnects while shared discovery is still in flight: no second fetch.
		req2Ctx, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel2()
		_, err = s.Verify(req2Ctx, token)
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
		assert.Equal(t, int32(1), discHits.Load(), "in-flight discovery must serialize concurrent misses")

		// Release discovery so it fails and arms refreshFloor; Caller 3 within
		// refreshFloor must be throttled with zero additional discovery hits.
		releaseDisc()
		for range 3 {
			_, err = s.Verify(context.Background(), token)
			requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
		}
		assert.Equal(t, int32(1), discHits.Load(), "failed discovery after disconnect must enforce refreshFloor")
	})

	t.Run("deferred JWKS 503 recovers after refreshFloor without MaxJWKSStaleness", func(t *testing.T) {
		t.Parallel()

		provKey := mintRSA(t, "prov-503-1")
		jwksOnly := mintRSA(t, "jwks-503-only")
		js := newJWKSServer(t, jwksOnly.jwk)

		var down atomic.Bool
		var hits atomic.Int32
		down.Store(true)
		js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			if down.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(marshalJWKS(t, jwksOnly.jwk))
		})

		cfg := testDiscoveryConfig(js.srv.URL)
		cfg.JWKSURL = js.srv.URL
		cfg.JWKSRefreshInterval = 15 * time.Minute
		cfg.KeyProvider = staticKeyProvider{{KeyID: "prov-503-1", Key: provKey.priv.Public()}}
		tr := Trust{ID: "hybrid-503", Config: cfg}

		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()

		s, errs := NewTrustSet(preCanceled, []Trust{tr})
		t.Cleanup(s.Close)
		require.Empty(t, errs)

		token := jwksOnly.mint(t, js.srv.URL)

		// First miss runs deferred init, hits 503, and stamps lastRefresh.
		_, err := s.Verify(context.Background(), token)
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
		hitsAfterInit := hits.Load()
		assert.Positive(t, hitsAfterInit)

		// Subsequent misses within refreshFloor must be throttled without
		// hitting the JWKS endpoint again.
		for range 3 {
			_, err = s.Verify(context.Background(), token)
			requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
		}
		assert.Equal(t, hitsAfterInit, hits.Load(), "misses inside refreshFloor must not refetch")

		// Bring JWKS up: once refreshFloor elapses, Verify recovers without
		// waiting for the 15-minute background refresh interval.
		down.Store(false)
		require.Eventually(t, func() bool {
			p, verifyErr := s.Verify(context.Background(), token)
			return verifyErr == nil && p.Verification.KeySource == KeySourceJWKS
		}, 5*time.Second, 50*time.Millisecond)
	})
}

func TestTrustSetWithUnavailableRetryIndependentCooldownTimestamps(t *testing.T) {
	t.Parallel()

	const cooldown = 10 * time.Second
	fastKey := mintRSA(t, "fast-1")
	fastSrv, fastDown, _ := switchableDiscoveryServer(t, fastKey)

	slowKey := mintRSA(t, "slow-1")
	slowJWKS := marshalJWKS(t, slowKey.jwk)

	fastRecorded := make(chan struct{})
	var fastRecordedOnce sync.Once
	var clockMu sync.Mutex
	cur := time.Now()
	clock := func() time.Time {
		clockMu.Lock()
		now := cur
		clockMu.Unlock()
		// The first clock reading during NewTrustSet comes from the fast
		// trust's worker recording its failed-attempt completion time.
		fastRecordedOnce.Do(func() { close(fastRecorded) })
		return now
	}

	slowSrv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == oidcDiscoveryPath {
				select {
				case <-fastRecorded:
				case <-r.Context().Done():
					return
				}
				// Advance the clock past the cooldown while slow trust is still
				// building, before NewTrustSet returns.
				clockMu.Lock()
				cur = cur.Add(cooldown)
				clockMu.Unlock()
				serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(slowJWKS)
		}
	})

	s, errs := NewTrustSet(context.Background(),
		[]Trust{discoveryTrust("fast", fastSrv), discoveryTrust("slow", slowSrv)},
		WithClock(clock), WithUnavailableRetry(cooldown))
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	assert.Equal(t, "fast", errs[0].ID)
	assert.ErrorIs(t, &errs[0], ErrTrustUnavailable)

	// Recover fast trust: its cooldown already elapsed while slow trust was
	// building, so the very first Verify must recover without waiting again.
	fastDown.Store(false)
	p, err := s.Verify(context.Background(), fastKey.mint(t, fastSrv.URL))
	require.NoError(t, err)
	assert.Equal(t, "fast", p.Trust.ID)
}

func TestTrustSetRetryUnavailableCooldownInteraction(t *testing.T) {
	t.Parallel()

	t.Run("canceled RetryUnavailable does not poison automatic retry cooldown", func(t *testing.T) {
		t.Parallel()

		const cooldown = 5 * time.Minute
		key := mintRSA(t, "cancel-cd-1")
		jwksBytes := marshalJWKS(t, key.jwk)

		var mode atomic.Int32 // 0 = 503, 1 = block until canceled, 2 = healthy
		started := make(chan struct{})
		var startOnce sync.Once

		srv := discoveryServer(t, func(srvURL string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				switch mode.Load() {
				case 0:
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case 1:
					startOnce.Do(func() { close(started) })
					<-r.Context().Done()
					return
				}
				if r.URL.Path == oidcDiscoveryPath {
					serveDiscovery(srvURL, srvURL+"/jwks.json", nil)(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jwksBytes)
			}
		})

		now := time.Now()
		var clockMu sync.Mutex
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("cancel-cd", srv)},
			WithClock(clock), WithUnavailableRetry(cooldown))
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)
		assert.ErrorIs(t, &errs[0], ErrTrustUnavailable)

		// Advance past the initial cooldown, then cancel RetryUnavailable mid-discovery.
		clockMu.Lock()
		now = now.Add(cooldown + time.Second)
		clockMu.Unlock()
		mode.Store(1)

		retryCtx, cancelRetry := context.WithCancel(context.Background())
		retryDone := make(chan []TrustError, 1)
		go func() {
			retryDone <- s.RetryUnavailable(retryCtx)
		}()

		<-started
		cancelRetry()
		retryErrs := <-retryDone
		require.Len(t, retryErrs, 1)
		assert.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)
		assert.ErrorIs(t, &retryErrs[0], context.Canceled)

		// Bring the issuer up without advancing the clock: automatic retry on
		// Verify must recover immediately because the canceled retry did not
		// reset lastAttempt.
		mode.Store(2)
		p, err := s.Verify(context.Background(), key.mint(t, srv.URL))
		require.NoError(t, err)
		assert.Equal(t, "cancel-cd", p.Trust.ID)
	})

	t.Run("failed RetryUnavailable resets automatic retry cooldown", func(t *testing.T) {
		t.Parallel()

		const cooldown = 5 * time.Minute
		key := mintRSA(t, "fail-cd-1")
		srv, down, _ := switchableDiscoveryServer(t, key)

		now := time.Now()
		var clockMu sync.Mutex
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		s, errs := NewTrustSet(context.Background(), []Trust{discoveryTrust("fail-cd", srv)},
			WithClock(clock), WithUnavailableRetry(cooldown))
		t.Cleanup(s.Close)
		require.Len(t, errs, 1)

		// Advance past the initial cooldown and let RetryUnavailable fail with 503.
		clockMu.Lock()
		now = now.Add(cooldown + time.Second)
		clockMu.Unlock()

		retryErrs := s.RetryUnavailable(context.Background())
		require.Len(t, retryErrs, 1)
		assert.ErrorIs(t, &retryErrs[0], ErrTrustUnavailable)

		// Bring issuer up: Verify must remain on cooldown until another cooldown elapses.
		down.Store(false)
		token := key.mint(t, srv.URL)
		_, err := s.Verify(context.Background(), token)
		requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)

		clockMu.Lock()
		now = now.Add(cooldown + time.Second)
		clockMu.Unlock()

		p, err := s.Verify(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, "fail-cd", p.Trust.ID)
	})
}
