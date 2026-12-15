// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/authn"
)

const (
	jwtTestDomain        = "example.org"
	jwtTestSubject       = "spiffe://example.org/workload"
	jwtTestKID           = "shared"
	jwtTestHeader        = `{"alg":"RS256","kid":"shared"}`
	jwtTestAud           = "a"
	jwtTestAudienceClaim = "aud"
	jwtTestExpiryClaim   = "exp"
	jwtTestFirstCheck    = "first"
	jwtTestSecondCheck   = "second"
	jwtTestDefaultAud    = "fallback-audience"
)

func jwtTestTime() time.Time { return time.Unix(1_800_000_000, 0).UTC() }

func jwtTestRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

func jwtTestBundle(key crypto.Signer) Bundle {
	return Bundle{JWTAuthorities: []authn.PublicKey{{KeyID: jwtTestKID, Key: key.Public()}}}
}

type jwtTestSource struct {
	source BundleSource
	calls  atomic.Int32
}

func (s *jwtTestSource) Bundle(ctx context.Context) (Bundle, error) {
	s.calls.Add(1)
	return s.source.Bundle(ctx)
}

type jwtTestSnapshot struct{ current atomic.Pointer[Bundle] }

func (s *jwtTestSnapshot) Bundle(_ context.Context) (Bundle, error) {
	return *s.current.Load(), nil
}

func jwtTestVerifier(t *testing.T, cfg JWTConfig, trusts ...Trust) *JWTVerifier {
	t.Helper()
	v, err := NewJWTVerifier(trusts, cfg, WithClock(jwtTestTime))
	require.NoError(t, err)
	return v
}

func jwtTestClaims() jwt.MapClaims {
	return jwt.MapClaims{"sub": jwtTestSubject, jwtTestAudienceClaim: jwtTestAud, jwtTestExpiryClaim: jwtTestTime().Add(time.Minute).Unix()}
}

func jwtTestJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	return string(raw)
}

// Sign the exact JSON supplied by the test, without re-encoding members or numbers.
func signTestSVID(t *testing.T, method jwt.SigningMethod, key crypto.Signer, header, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	sig, err := method.Sign(input, key)
	require.NoError(t, err)
	return input + "." + enc.EncodeToString(sig)
}

func requireJWTRejection(t *testing.T, p authn.Principal, err error, code authn.Code, reason authn.Reason, status int) {
	t.Helper()
	var authErr *authn.Error
	require.ErrorAs(t, err, &authErr)
	require.Equal(t, code, authErr.Code)
	require.Equal(t, reason, authErr.Reason)
	require.Equal(t, status, authErr.HTTPStatus())
	require.Equal(t, authn.Principal{}, p)
}

func TestJWTVerifierPrincipal(t *testing.T) {
	t.Parallel()

	const jwtType, joseType = "JWT", "JOSE"
	rsaKey := jwtTestRSA(t)
	tag := &struct{ binding string }{binding: "host-binding"}
	for _, tt := range []struct {
		method jwt.SigningMethod
		curve  elliptic.Curve
		typ    string
	}{
		{method: jwt.SigningMethodRS256},
		{method: jwt.SigningMethodRS384, typ: jwtType},
		{method: jwt.SigningMethodRS512, typ: joseType},
		{method: jwt.SigningMethodPS256, typ: jwtType},
		{method: jwt.SigningMethodPS384, typ: joseType},
		{method: jwt.SigningMethodPS512},
		{method: jwt.SigningMethodES256, curve: elliptic.P256(), typ: joseType},
		{method: jwt.SigningMethodES384, curve: elliptic.P384()},
		{method: jwt.SigningMethodES512, curve: elliptic.P521(), typ: jwtType},
	} {
		t.Run(tt.method.Alg(), func(t *testing.T) {
			t.Parallel()
			var key crypto.Signer = rsaKey
			if tt.curve != nil {
				var err error
				key, err = ecdsa.GenerateKey(tt.curve, rand.Reader)
				require.NoError(t, err)
			}
			header := map[string]string{"alg": tt.method.Alg(), "kid": jwtTestKID}
			if tt.typ != "" {
				header["typ"] = tt.typ
			}
			claims := jwtTestClaims()
			claims["iss"], claims["name"], claims["scope"] = "https://issuer.example", "Workload", "read write"
			claims["iat"], claims["nbf"] = jwtTestTime().Add(-time.Minute).Unix(), jwtTestTime().Unix()
			v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestAud}}, Trust{
				ID: "local", TrustDomain: jwtTestDomain, Source: StaticBundle(jwtTestBundle(key)), Tag: tag,
			})
			raw := signTestSVID(t, tt.method, key, jwtTestJSON(t, header), jwtTestJSON(t, claims))
			p, err := v.Verify(t.Context(), raw)
			require.NoError(t, err)
			require.Equal(t, authn.MethodSPIFFEJWT, p.Method())
			require.Equal(t, jwtTestSubject, p.Subject)
			require.Empty(t, p.Issuer)
			require.Empty(t, p.Name)
			require.Nil(t, p.Scopes)
			require.Zero(t, p.Verification)
			require.Equal(t, "local", p.Trust.ID)
			require.Equal(t, jwtTestDomain, p.Trust.TrustDomain)
			require.Same(t, tag, p.Trust.Tag)
			require.True(t, p.AdmittedAfterExpiry.IsZero())
			for name, value := range claims {
				got, ok := p.RawClaim(name)
				require.True(t, ok, name)
				require.Equal(t, jwtTestJSON(t, value), string(got), name)
				require.Equal(t, jwtTestJSON(t, value), jwtTestJSON(t, p.Claims[name]), name)
			}
		})
	}
}

func TestJWTVerifierRoutes(t *testing.T) {
	t.Parallel()

	const domainB, domainDefault = "other.example", "default.example"
	keyA, keyB := jwtTestRSA(t), jwtTestRSA(t)
	for _, tt := range []struct {
		name, domain, audience string
		key                    *rsa.PrivateKey
		want                   authn.Reason
	}{
		{name: "first override", domain: jwtTestDomain, audience: jwtTestAud, key: keyA},
		{name: "second override", domain: domainB, audience: "b", key: keyB},
		{name: "inherits default", domain: domainDefault, audience: jwtTestDefaultAud, key: keyA},
		{name: "first rejects second audience", domain: jwtTestDomain, audience: "b", key: keyA, want: authn.ReasonAudience},
		{name: "second rejects first audience", domain: domainB, audience: jwtTestAud, key: keyB, want: authn.ReasonAudience},
		{name: "override replaces default", domain: jwtTestDomain, audience: jwtTestDefaultAud, key: keyA, want: authn.ReasonAudience},
		{name: "default does not inherit override", domain: domainDefault, audience: jwtTestAud, key: keyA, want: authn.ReasonAudience},
		{name: "first key cannot sign for second", domain: domainB, audience: "b", key: keyA, want: authn.ReasonSignature},
		{name: "second key cannot sign for first", domain: jwtTestDomain, audience: jwtTestAud, key: keyB, want: authn.ReasonSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sources := map[string]*jwtTestSource{
				jwtTestDomain: {source: StaticBundle(jwtTestBundle(keyA))},
				domainB:       {source: StaticBundle(jwtTestBundle(keyB))},
				domainDefault: {source: StaticBundle(jwtTestBundle(keyA))},
			}
			v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestDefaultAud}},
				Trust{TrustDomain: jwtTestDomain, Audiences: []string{jwtTestAud}, Source: sources[jwtTestDomain]},
				Trust{TrustDomain: domainB, Audiences: []string{"b"}, Source: sources[domainB]},
				Trust{TrustDomain: domainDefault, Source: sources[domainDefault]},
			)
			for domain, source := range sources {
				require.Zero(t, source.calls.Load(), domain)
			}
			claims := jwtTestClaims()
			sub := "spiffe://" + tt.domain + "/workload"
			claims["sub"], claims[jwtTestAudienceClaim] = sub, tt.audience
			raw := signTestSVID(t, jwt.SigningMethodRS256, tt.key, jwtTestHeader, jwtTestJSON(t, claims))
			p, err := v.Verify(t.Context(), raw)
			if tt.want == "" {
				require.NoError(t, err)
				require.Equal(t, sub, p.Subject)
				require.Equal(t, authn.TrustRef{ID: tt.domain, TrustDomain: tt.domain}, p.Trust)
			} else {
				requireJWTRejection(t, p, err, authn.CodeInvalidToken, tt.want, http.StatusUnauthorized)
			}
			for domain, source := range sources {
				if domain == tt.domain {
					require.EqualValues(t, 1, source.calls.Load(), domain)
				} else {
					require.Zero(t, source.calls.Load(), domain)
				}
			}
		})
	}
}

func TestNewJWTVerifier(t *testing.T) {
	t.Parallel()

	rs256 := jwt.SigningMethodRS256.Alg()
	for _, tt := range []struct {
		name        string
		cfg         JWTConfig
		options     []VerifierOption
		noTrusts    bool
		wantText    string
		notWantText string
	}{
		{name: "empty trust list", cfg: JWTConfig{Audiences: []string{jwtTestAud}}, noTrusts: true, wantText: "at least one trust"},
		{name: "trust without override or default", wantText: "other.example"},
		{name: "shared leeway error names no trust domain", cfg: JWTConfig{Audiences: []string{jwtTestAud}, Leeway: 5 * time.Minute},
			wantText: "spiffe: JWT config:", notWantText: jwtTestDomain},
		{name: "shared check error names no trust domain", cfg: JWTConfig{Checks: []authn.Check{nil}},
			wantText: "spiffe: JWT config:", notWantText: jwtTestDomain},
		{name: "negative remaining lifetime", cfg: JWTConfig{Audiences: []string{jwtTestAud}, MaxRemainingLifetime: -time.Nanosecond},
			wantText: "max remaining lifetime must not be negative"},
		{name: "unsupported algorithm", cfg: JWTConfig{Algs: []string{"HS256"}}, wantText: "supported algorithm"},
		{name: "duplicate algorithm", cfg: JWTConfig{Algs: []string{rs256, rs256}}, wantText: "repeats"},
		{name: "nil clock", options: []VerifierOption{WithClock(nil)}, wantText: "clock must not"},
		{name: "default for second trust", cfg: JWTConfig{Audiences: []string{jwtTestAud}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := &jwtTestSource{source: UnavailableBundleSource(nil)}
			trusts := []Trust{
				{TrustDomain: jwtTestDomain, Audiences: []string{jwtTestAud}, Source: source},
				{TrustDomain: "other.example", Source: source},
			}
			if tt.noTrusts {
				trusts = nil
			}
			v, err := NewJWTVerifier(trusts, tt.cfg, tt.options...)
			if tt.wantText == "" {
				require.NoError(t, err)
				require.NotNil(t, v)
			} else {
				require.ErrorContains(t, err, tt.wantText)
				require.Nil(t, v)
			}
			if tt.notWantText != "" {
				require.NotContains(t, err.Error(), tt.notWantText)
			}
			require.Zero(t, source.calls.Load())
		})
	}
}

func TestJWTVerifierPreflight(t *testing.T) {
	t.Parallel()

	key := jwtTestRSA(t)
	header := base64.RawURLEncoding.EncodeToString([]byte(jwtTestHeader))
	payload := base64.RawURLEncoding.EncodeToString([]byte(jwtTestJSON(t, jwtTestClaims())))
	for _, tt := range []struct {
		name, header, payload, raw string
		algs                       []string
		want                       authn.Reason
		opaque                     bool
		redact                     string
	}{
		{name: "not compact", raw: "not-a-jwt", want: authn.ReasonMalformed, opaque: true},
		{name: "oversized", raw: strings.Repeat("a", 16<<10) + "..", want: authn.ReasonMalformed, opaque: true},
		{name: "CR in compact header", raw: header + "\r." + payload + ".AA", want: authn.ReasonMalformed, opaque: true},
		{name: "LF in compact payload", raw: header + ".\n" + payload + ".AA", want: authn.ReasonMalformed, opaque: true},
		{name: "CRLF in compact signature", raw: header + "." + payload + ".A\r\nA", want: authn.ReasonMalformed, opaque: true},
		{name: "bad base64url", raw: "*.e30.AA", want: authn.ReasonMalformed, opaque: true},
		{name: "null header", header: `null`, want: authn.ReasonMalformed, opaque: true},
		{name: "array payload", payload: `[]`, want: authn.ReasonMalformed, opaque: true},
		{name: "duplicate header alg", header: `{"alg":"none","alg":"RS256","kid":"shared"}`, want: authn.ReasonMalformed},
		{name: "duplicate escaped subject", payload: `{"sub":"user-123","\u0073ub":"spiffe://example.org/workload"}`, want: authn.ReasonMalformed},
		{name: "nested duplicate claim", payload: `{"sub":"spiffe://example.org/workload","extra":{"a":1,"a":2}}`, want: authn.ReasonMalformed},
		{name: "lone surrogate", payload: `{"sub":"spiffe://example.org/workload","extra":"\ud800"}`, want: authn.ReasonMalformed},
		{name: "invalid UTF-8", payload: "{\"sub\":\"spiffe://example.org/workload\",\"extra\":\"\xff\"}", want: authn.ReasonMalformed},
		{name: "trailing JSON precedes header policy", header: `{"alg":"none"}`, payload: `{} {}`, want: authn.ReasonMalformed, opaque: true},
		{name: "OIDC subject precedes header policy", header: `{"alg":"RS256","typ":"at+jwt","x5t":"local"}`,
			payload: `{"sub":"user-123"}`, want: authn.ReasonUnknownTrustDomain, redact: "user-123"},
		{name: "unknown route precedes alg", header: `{"alg":"none"}`, payload: `{"sub":"spiffe://unknown.example/workload"}`,
			want: authn.ReasonUnknownTrustDomain, redact: "unknown.example"},
		{name: "invalid workload subject", payload: `{"sub":"spiffe://example.org"}`, want: authn.ReasonSubject},
		{name: "none precedes crit and extra header", header: `{"alg":"none","crit":["jwk"],"jwk":{}}`, want: authn.ReasonUnsupportedAlg},
		{name: "configured allow-list", algs: []string{"PS256"}, want: authn.ReasonUnsupportedAlg},
		{name: "crit precedes extra header", header: `{"alg":"RS256","crit":["jwk"],"jwk":{}}`, want: authn.ReasonCriticalHeader},
		{name: "jwk precedes typ and kid", header: `{"alg":"RS256","jwk":{},"typ":"at+jwt"}`, want: authn.ReasonMalformed},
		{name: "typ precedes kid", header: `{"alg":"RS256","typ":"at+jwt"}`, want: authn.ReasonTokenType},
		{name: "present null typ", header: `{"alg":"RS256","kid":"shared","typ":null}`, want: authn.ReasonTokenType},
		{name: "typ is case sensitive", header: `{"alg":"RS256","kid":"shared","typ":"jwt"}`, want: authn.ReasonTokenType},
		{name: "missing kid", header: `{"alg":"RS256"}`, want: authn.ReasonUnknownKID},
		{name: "empty kid", header: `{"alg":"RS256","kid":""}`, want: authn.ReasonUnknownKID},
		{name: "non-string kid", header: `{"alg":"RS256","kid":123}`, want: authn.ReasonUnknownKID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// An already stale trust and unavailable bundle must not mask preflight errors.
			source := &jwtTestSource{source: UnavailableBundleSource(nil)}
			v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestAud}, Algs: tt.algs},
				Trust{TrustDomain: jwtTestDomain, Source: source, NotAfter: jwtTestTime()})
			raw := tt.raw
			if raw == "" {
				header, payload := tt.header, tt.payload
				if header == "" {
					header = jwtTestHeader
				}
				if payload == "" {
					payload = jwtTestJSON(t, jwtTestClaims())
				}
				raw = signTestSVID(t, jwt.SigningMethodRS256, key, header, payload)
			}
			p, err := v.Verify(t.Context(), raw)
			requireJWTRejection(t, p, err, authn.CodeInvalidToken, tt.want, http.StatusUnauthorized)
			require.Equal(t, tt.opaque, authn.PossiblyOpaque(err))
			require.Zero(t, source.calls.Load(), "preflight must not read any bundle")
			if tt.redact != "" {
				require.NotContains(t, err.Error(), tt.redact)
			}
		})
	}
}

func TestJWTVerifierBundleStates(t *testing.T) {
	t.Parallel()

	key := jwtTestRSA(t)
	wildcard := Bundle{JWTAuthorities: []authn.PublicKey{{Key: key.Public()}}}
	// Bypass StaticBundle filtering to exercise the verifier's own check.
	snapshot := &jwtTestSnapshot{}
	snapshot.current.Store(&wildcard)
	raw := signTestSVID(t, jwt.SigningMethodRS256, key, jwtTestHeader, jwtTestJSON(t, jwtTestClaims()))
	staleCause := fmt.Errorf("snapshot: %w", ErrBundleStale)
	for _, tt := range []struct {
		name      string
		source    BundleSource
		notAfter  time.Time
		want      authn.Reason
		wantCause error
		wantCalls int32
		status    int
	}{
		{name: "fresh until NotAfter", source: StaticBundle(jwtTestBundle(key)), notAfter: jwtTestTime().Add(time.Second), wantCalls: 1},
		{name: "empty snapshot", source: StaticBundle(Bundle{}), want: authn.ReasonUnknownKID, wantCalls: 1, status: http.StatusUnauthorized},
		{name: "all authorities ignored", source: snapshot, want: authn.ReasonUnknownKID, wantCalls: 1, status: http.StatusUnauthorized},
		{name: "NotAfter is exclusive", source: UnavailableBundleSource(nil), notAfter: jwtTestTime(),
			want: authn.ReasonTrustStale, status: http.StatusServiceUnavailable},
		{name: "stale snapshot", source: UnavailableBundleSource(staleCause),
			want: authn.ReasonKeysStale, wantCause: ErrBundleStale, wantCalls: 1, status: http.StatusServiceUnavailable},
		{name: "unavailable snapshot", source: UnavailableBundleSource(context.DeadlineExceeded),
			want: authn.ReasonKeysUnavailable, wantCause: context.DeadlineExceeded, wantCalls: 1, status: http.StatusServiceUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := &jwtTestSource{source: tt.source}
			v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestAud}},
				Trust{TrustDomain: jwtTestDomain, Source: source, NotAfter: tt.notAfter})
			p, err := v.Verify(t.Context(), raw)
			switch tt.status {
			case http.StatusServiceUnavailable:
				requireJWTRejection(t, p, err, authn.CodeUnavailable, tt.want, tt.status)
			case http.StatusUnauthorized:
				requireJWTRejection(t, p, err, authn.CodeInvalidToken, tt.want, tt.status)
			default:
				require.NoError(t, err)
			}
			if tt.wantCause != nil {
				require.ErrorIs(t, err, tt.wantCause)
			}
			require.Equal(t, tt.wantCalls, source.calls.Load())
		})
	}
}

func TestJWTVerifierBundleRotation(t *testing.T) {
	t.Parallel()

	oldKey, newKey := jwtTestRSA(t), jwtTestRSA(t)
	payload := jwtTestJSON(t, jwtTestClaims())
	oldToken := signTestSVID(t, jwt.SigningMethodRS256, oldKey, jwtTestHeader, payload)
	newToken := signTestSVID(t, jwt.SigningMethodRS256, newKey, jwtTestHeader, payload)
	source := &jwtTestSnapshot{}
	v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestAud}}, Trust{TrustDomain: jwtTestDomain, Source: source})

	// Publish two immutable snapshots to the same verifier. The kid does not change.
	for _, phase := range []struct {
		key              *rsa.PrivateKey
		current, retired string
	}{
		{key: oldKey, current: oldToken, retired: newToken},
		{key: newKey, current: newToken, retired: oldToken},
	} {
		bundle := jwtTestBundle(phase.key)
		source.current.Store(&bundle)
		p, err := v.Verify(t.Context(), phase.current)
		require.NoError(t, err)
		require.Equal(t, jwtTestSubject, p.Subject)
		p, err = v.Verify(t.Context(), phase.retired)
		requireJWTRejection(t, p, err, authn.CodeInvalidToken, authn.ReasonSignature, http.StatusUnauthorized)
	}
}

func TestJWTVerifierClaimsAndChecks(t *testing.T) {
	t.Parallel()

	key, otherKey := jwtTestRSA(t), jwtTestRSA(t)
	now := jwtTestTime()
	const fractionalCap = time.Minute + 125*time.Millisecond
	fractionalBoundary := float64(now.Add(time.Minute).Unix()) + 0.125
	for _, tt := range []struct {
		name, omit                        string
		claims                            jwt.MapClaims
		cfg                               JWTConfig
		wrongKey, failCheck, badSignature bool
		want                              authn.Reason
		wantChecks                        []string
	}{
		{name: "sole string audience", wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "sole array audience", claims: jwt.MapClaims{jwtTestAudienceClaim: []string{jwtTestAud}}, wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "caller check stops pipeline", failCheck: true, want: authn.ReasonCheck, wantChecks: []string{jwtTestFirstCheck}},
		{name: "signature precedes required claims", omit: jwtTestExpiryClaim, wrongKey: true, want: authn.ReasonSignature},
		{name: "malformed signature is not opaque", badSignature: true, want: authn.ReasonMalformed},
		{name: "missing exp", omit: jwtTestExpiryClaim, want: authn.ReasonExpirationMissing},
		{name: "missing aud", omit: jwtTestAudienceClaim, want: authn.ReasonAudience},
		{name: "empty aud array", claims: jwt.MapClaims{jwtTestAudienceClaim: []string{}}, want: authn.ReasonAudience},
		{name: "non-string audience", claims: jwt.MapClaims{jwtTestAudienceClaim: []any{jwtTestAud, 1}}, want: authn.ReasonAudience},
		{name: "expiration precedes audience", claims: jwt.MapClaims{jwtTestExpiryClaim: now.Add(-time.Minute - time.Second).Unix()},
			omit: jwtTestAudienceClaim, want: authn.ReasonExpired},
		{name: "expired past leeway cannot be admitted", claims: jwt.MapClaims{jwtTestExpiryClaim: now.Add(-61 * time.Second).Unix()}, want: authn.ReasonExpired},
		{name: "within default sixty-second leeway", claims: jwt.MapClaims{jwtTestExpiryClaim: now.Add(-30 * time.Second).Unix()},
			wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "same expiry with leeway disabled", claims: jwt.MapClaims{jwtTestExpiryClaim: now.Add(-30 * time.Second).Unix()},
			cfg: JWTConfig{DisableLeeway: true}, want: authn.ReasonExpired},
		{name: "at configured leeway boundary", claims: jwt.MapClaims{jwtTestExpiryClaim: now.Add(-30 * time.Second).Unix()},
			cfg: JWTConfig{Leeway: 30 * time.Second}, want: authn.ReasonExpired},
		{name: "nbf beyond leeway", claims: jwt.MapClaims{"nbf": now.Add(61 * time.Second).Unix()}, want: authn.ReasonNotYetValid},
		{name: "iat beyond leeway", claims: jwt.MapClaims{"iat": now.Add(61 * time.Second).Unix()}, want: authn.ReasonIssuedInFuture},
		{name: "time claims within leeway", claims: jwt.MapClaims{"iat": now.Add(time.Minute).Unix(), "nbf": now.Add(time.Minute).Unix()},
			wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "cnf precedes sole audience check", claims: jwt.MapClaims{"cnf": map[string]string{"jkt": "local"}, jwtTestAudienceClaim: []string{jwtTestAud, "b"}},
			want: authn.ReasonTokenKind},
		{name: "lifetime cap precedes caller checks", cfg: JWTConfig{MaxRemainingLifetime: 59 * time.Second}, want: authn.ReasonLifetime},
		{name: "at lifetime cap", cfg: JWTConfig{MaxRemainingLifetime: time.Minute}, wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "just below fractional lifetime cap", cfg: JWTConfig{MaxRemainingLifetime: fractionalCap},
			claims: jwt.MapClaims{jwtTestExpiryClaim: math.Nextafter(fractionalBoundary, 0)}, wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "at fractional lifetime cap", cfg: JWTConfig{MaxRemainingLifetime: fractionalCap},
			claims: jwt.MapClaims{jwtTestExpiryClaim: fractionalBoundary}, wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "just above fractional lifetime cap", cfg: JWTConfig{MaxRemainingLifetime: fractionalCap},
			claims: jwt.MapClaims{jwtTestExpiryClaim: math.Nextafter(fractionalBoundary, math.Inf(1))}, want: authn.ReasonLifetime},
		{name: "multiple audiences rejected by default", claims: jwt.MapClaims{jwtTestAudienceClaim: []string{jwtTestAud, "b"}}, want: authn.ReasonAudience},
		{name: "duplicate audience still counts twice", claims: jwt.MapClaims{jwtTestAudienceClaim: []string{jwtTestAud, jwtTestAud}}, want: authn.ReasonAudience},
		{name: "multiple audiences enabled", claims: jwt.MapClaims{jwtTestAudienceClaim: []string{"b", jwtTestAud}},
			cfg: JWTConfig{AllowMultipleAudiences: true}, wantChecks: []string{jwtTestFirstCheck, jwtTestSecondCheck}},
		{name: "multiple audiences still need a match", claims: jwt.MapClaims{jwtTestAudienceClaim: []string{"b", "c"}},
			cfg: JWTConfig{AllowMultipleAudiences: true}, want: authn.ReasonAudience},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var calls []string
			var times []time.Time
			var subjects []any
			checkErr := errors.New("first check refused")
			cfg := tt.cfg
			cfg.Audiences = []string{jwtTestAud}
			cfg.Checks = []authn.Check{
				authn.CheckFunc(func(claims map[string]any, at time.Time) error {
					calls, times, subjects = append(calls, jwtTestFirstCheck), append(times, at), append(subjects, claims["sub"])
					if tt.failCheck {
						return checkErr
					}
					return nil
				}),
				authn.CheckFunc(func(claims map[string]any, at time.Time) error {
					calls, times, subjects = append(calls, jwtTestSecondCheck), append(times, at), append(subjects, claims["sub"])
					return nil
				}),
			}
			source := &jwtTestSource{source: StaticBundle(jwtTestBundle(key))}
			v := jwtTestVerifier(t, cfg, Trust{TrustDomain: jwtTestDomain, Source: source})
			claims := jwtTestClaims()
			for name, value := range tt.claims {
				claims[name] = value
			}
			delete(claims, tt.omit)
			signer := key
			if tt.wrongKey {
				signer = otherKey
			}
			raw := signTestSVID(t, jwt.SigningMethodRS256, signer, jwtTestHeader, jwtTestJSON(t, claims))
			if tt.badSignature {
				raw = raw[:strings.LastIndexByte(raw, '.')+1] + "*"
			}
			p, err := v.Verify(t.Context(), raw)
			if tt.badSignature {
				require.Zero(t, source.calls.Load())
			}
			if tt.want == "" {
				require.NoError(t, err)
				require.True(t, p.AdmittedAfterExpiry.IsZero(), "leeway is not expired-token admission")
			} else {
				requireJWTRejection(t, p, err, authn.CodeInvalidToken, tt.want, http.StatusUnauthorized)
				require.False(t, authn.PossiblyOpaque(err))
			}
			if tt.failCheck {
				require.ErrorIs(t, err, checkErr)
			}
			require.Equal(t, tt.wantChecks, calls)
			for i := range calls {
				require.Equal(t, now, times[i])
				require.Equal(t, jwtTestSubject, subjects[i])
			}
		})
	}
}

func TestJWTVerifierPrincipalExpiry(t *testing.T) {
	t.Parallel()

	key := jwtTestRSA(t)
	v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestAud}}, Trust{
		TrustDomain: jwtTestDomain, Source: StaticBundle(jwtTestBundle(key)),
	})
	for _, tt := range []struct {
		name, exp string
		want      time.Time
	}{
		{name: "fractional expiry", exp: "1800000060.1250", want: jwtTestTime().Add(time.Minute + 125*time.Millisecond)},
		{name: "exponent within leeway", exp: "1.79999997025e9", want: jwtTestTime().Add(-30*time.Second + 250*time.Millisecond)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := jwtTestClaims()
			claims[jwtTestExpiryClaim] = json.RawMessage(tt.exp)
			raw := signTestSVID(t, jwt.SigningMethodRS256, key, jwtTestHeader, jwtTestJSON(t, claims))
			p, err := v.Verify(t.Context(), raw)
			require.NoError(t, err)
			original, ok := p.RawClaim(jwtTestExpiryClaim)
			require.True(t, ok)
			require.Equal(t, tt.exp, string(original))

			// Neither the caller's claim map nor its copy of the raw bytes is authoritative.
			p.Claims[jwtTestExpiryClaim] = float64(42)
			clear(original)
			got, ok := p.Expiry()
			require.True(t, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestJWTVerifierConcurrentVerify(t *testing.T) {
	t.Parallel()

	key, otherKey := jwtTestRSA(t), jwtTestRSA(t)
	v := jwtTestVerifier(t, JWTConfig{Audiences: []string{jwtTestAud}}, Trust{
		TrustDomain: jwtTestDomain, Source: StaticBundle(jwtTestBundle(key)),
	})
	payload := jwtTestJSON(t, jwtTestClaims())
	valid := signTestSVID(t, jwt.SigningMethodRS256, key, jwtTestHeader, payload)
	forged := signTestSVID(t, jwt.SigningMethodRS256, otherKey, jwtTestHeader, payload)

	const workers = 32
	errs := make(chan error, workers)
	for i := range workers {
		go func() {
			raw, wantErr := valid, false
			if i%2 == 1 {
				raw, wantErr = forged, true
			}
			p, err := v.Verify(t.Context(), raw)
			switch {
			case wantErr && err == nil:
				errs <- errors.New("forged token accepted")
			case !wantErr && err != nil:
				errs <- err
			case !wantErr && p.Subject != jwtTestSubject:
				errs <- fmt.Errorf("unexpected subject %q", p.Subject)
			default:
				errs <- nil
			}
		}()
	}
	for range workers {
		require.NoError(t, <-errs)
	}
}
