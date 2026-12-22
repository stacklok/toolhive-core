// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tsIssuer is a TrustSet test issuer: a JWKS server and the key it serves.
type tsIssuer struct {
	js  *jwksServer
	key rsaPair
}

func newTSIssuer(t *testing.T) tsIssuer {
	t.Helper()
	key := mintRSA(t, "k1")
	return tsIssuer{js: newJWKSServer(t, key.jwk), key: key}
}

func (i tsIssuer) url() string { return i.js.srv.URL }

func (i tsIssuer) trust(id string) Trust {
	cfg := validConfig()
	cfg.Issuer = i.url()
	cfg.JWKSURL = i.url() + "/jwks.json"
	cfg.AllowPrivateIP = true
	cfg.InsecureAllowHTTP = true
	return Trust{ID: id, Config: cfg}
}

func (i tsIssuer) mint(t *testing.T, opts ...mintOption) string {
	t.Helper()
	return i.key.mint(t, i.url(), opts...)
}

// providerTrust is a ProviderOnly trust for issuer, signed by key.
func providerTrust(id, issuer string, key rsaPair) Trust {
	cfg := validConfig()
	cfg.Issuer = issuer
	kid, _ := key.jwk.KeyID()
	cfg.KeyProvider = &fakeKeyProvider{keys: []PublicKey{{KeyID: kid, Key: key.priv.Public()}}}
	cfg.ProviderOnly = true
	return Trust{ID: id, Config: cfg}
}

func newSet(t *testing.T, trusts []Trust, opts ...SetOption) *TrustSet {
	t.Helper()
	s, errs := NewTrustSet(context.Background(), trusts, opts...)
	require.Empty(t, errs)
	t.Cleanup(s.Close)
	return s
}

func TestTrustSetRouting(t *testing.T) {
	t.Parallel()

	a, b := newTSIssuer(t), newTSIssuer(t)
	ta := a.trust("a")
	ta.Tag = "tag-a"
	s := newSet(t, []Trust{ta, b.trust("b")})
	ctx := context.Background()

	p, err := s.Verify(ctx, a.mint(t))
	require.NoError(t, err)
	assert.Equal(t, TrustRef{ID: "a", Issuer: a.url(), Tag: "tag-a"}, p.Trust)
	assert.Equal(t, testSubject, p.Subject)
	assert.Equal(t, MethodBearerJWT, p.Method())

	p, err = s.Verify(ctx, b.mint(t))
	require.NoError(t, err)
	assert.Equal(t, "b", p.Trust.ID)

	// Both keys have kid k1. A token claiming a's issuer but signed with b's
	// key is verified with a's keys only, so it fails.
	_, err = s.Verify(ctx, b.key.mint(t, a.url()))
	require.Error(t, err)
	assert.NotEqual(t, ReasonUnknownIssuer, reasonOf(t, err))
}

// TestTrustSetPerTrustPolicy checks that a token is accepted under the policy
// of the trust it routes to, and only that one: another trust's audience or
// Check never applies.
func TestTrustSetPerTrustPolicy(t *testing.T) {
	t.Parallel()

	const audA, audB, blocked = "https://a.example.com", "https://b.example.com", "mallory"
	a, b := newTSIssuer(t), newTSIssuer(t)
	ta := a.trust("a")
	ta.Config.Audiences = []string{audA}
	ta.Config.Checks = []Check{CheckFunc(func(claims map[string]any, _ time.Time) error {
		if claims[claimSub] == blocked {
			return errors.New("blocked subject")
		}
		return nil
	})}
	tb := b.trust("b")
	tb.Config.Audiences = []string{audB}
	s := newSet(t, []Trust{ta, tb})

	tests := []struct {
		name   string
		token  string
		want   Reason // empty means accepted
		wantID string
	}{
		{"a with a's audience", a.mint(t, withClaim(claimAud, audA)), "", "a"},
		{"a with b's audience", a.mint(t, withClaim(claimAud, audB)), ReasonAudience, ""},
		{"b with b's audience", b.mint(t, withClaim(claimAud, audB)), "", "b"},
		{"b with a's audience", b.mint(t, withClaim(claimAud, audA)), ReasonAudience, ""},
		{"a's check rejects", a.mint(t, withClaim(claimAud, audA), withClaim(claimSub, blocked)), ReasonCheck, ""},
		{"a's check does not apply to b", b.mint(t, withClaim(claimAud, audB), withClaim(claimSub, blocked)), "", "b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := s.Verify(context.Background(), tt.token)
			if tt.want != "" {
				requireAuthnError(t, err, CodeInvalidToken, tt.want)
				if tt.want == ReasonCheck {
					assert.Contains(t, err.Error(), `check 0 of trust "a" rejected the token: blocked subject`)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, p.Trust.ID)
		})
	}
}

func TestTrustSetPerTrustTokenTypes(t *testing.T) {
	t.Parallel()

	a, b := newTSIssuer(t), newTSIssuer(t)
	ta, tb := a.trust("a"), b.trust("b")
	ta.Config.AcceptedTokenTypes = []string{typAccessToken}
	ta.Config.AllowMissingTokenType = true
	tb.Config.AcceptedTokenTypes = []string{typAccessToken}
	tb.Config.DeniedTokenTypes = []string{typExtraDenied}
	s := newSet(t, []Trust{ta, tb})

	tests := []struct {
		name   string
		issuer tsIssuer
		header string
		want   Reason
		wantID string
	}{
		{"a missing typ", a, testHeaderWithoutTyp, "", "a"},
		{"b missing typ", b, testHeaderWithoutTyp, ReasonTokenType, ""},
		{"a extra typ", a, testHeaderExtraDeniedTyp, ReasonTokenType, ""},
		{"b extra typ", b, testHeaderExtraDeniedTyp, ReasonTokenKind, ""},
		{"a listed typ", a, testHeaderAccessTokenTyp, "", "a"},
		{"b listed typ", b, testHeaderAccessTokenTyp, "", "b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			payload, err := json.Marshal(defaultClaims(tt.issuer.url()))
			require.NoError(t, err)
			token := signRaw(t, jwt.SigningMethodRS256, tt.issuer.key.priv, []byte(tt.header), payload)
			p, err := s.Verify(context.Background(), token)
			if tt.want != "" {
				requireAuthnError(t, err, CodeInvalidToken, tt.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, p.Trust.ID)
			assert.Equal(t, testSubject, p.Subject)
		})
	}
}

func TestTrustSetStrictHeader(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	s := newSet(t, []Trust{a.trust("a")})
	payload, err := json.Marshal(defaultClaims(a.url()))
	require.NoError(t, err)
	header := []byte(`{"alg":"RS256","kid":"k1","kid":"k1"}`)

	token := signRaw(t, jwt.SigningMethodRS256, a.key.priv, header, payload)
	_, err = s.Verify(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
	assert.False(t, PossiblyOpaque(err), "a repeated header member is JWT-shaped")
}

// TestTrustSetStrictPayload checks that a payload the strict check refuses is
// refused before routing. Two trusts are installed, so a repeated `iss` would
// route to one of them if the peek read it. None of the rows is routed: the
// error is ReasonMalformed, not ReasonUnknownIssuer, and no JWKS server is
// contacted.
func TestTrustSetStrictPayload(t *testing.T) {
	t.Parallel()

	a, b := newTSIssuer(t), newTSIssuer(t)
	s := newSet(t, []Trust{a.trust("a"), b.trust("b")})
	a.js.settle(t)
	b.js.settle(t)
	ctx := context.Background()

	// A control: a well-formed token from a verifies, so the rows below fail
	// on their payload and not on the signing path.
	_, err := s.Verify(ctx, a.mint(t))
	require.NoError(t, err)

	header := []byte(`{"alg":"RS256","kid":"k1"}`)
	signPayload := func(payload string) string {
		return signRaw(t, jwt.SigningMethodRS256, a.key.priv, header, []byte(payload))
	}
	tests := []struct {
		name    string
		payload string
	}{
		{"iss A then iss B", fmt.Sprintf(`{%q:%q,%q:%q}`, claimIss, a.url(), claimIss, b.url())},
		{"iss B then iss A", fmt.Sprintf(`{%q:%q,%q:%q}`, claimIss, b.url(), claimIss, a.url())},
		{"sub twice", fmt.Sprintf(`{%q:%q,%q:"x",%q:"y"}`, claimIss, a.url(), claimSub, claimSub)},
		{"invalid UTF-8 in a string claim", fmt.Sprintf(`{%q:%q,%q:"`, claimIss, a.url(), claimSub) + "\xff" + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			token := signPayload(tt.payload)
			// The routing peek itself refuses the token: it yields no issuer
			// to route on. Verify alone cannot show this, because a routed
			// validator refuses the same payload with the same error.
			iss, _, peekErr := unverifiedIssuer(token)
			requireAuthnError(t, peekErr, CodeInvalidToken, ReasonMalformed)
			assert.Empty(t, iss)

			before := a.js.hits.Load() + b.js.hits.Load()
			_, err := s.Verify(ctx, token)
			requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
			assert.False(t, PossiblyOpaque(err), "a repeated name or invalid UTF-8 is JWT-shaped")
			assert.Equal(t, before, a.js.hits.Load()+b.js.hits.Load(),
				"a refused payload is not routed, so no JWKS server is contacted")
		})
	}
}

func TestTrustSetUnroutableTokens(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	s := newSet(t, []Trust{a.trust("a")})
	payload := func(body string) string {
		enc := base64.RawURLEncoding
		return enc.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`)) + "." + enc.EncodeToString([]byte(body)) + ".sig"
	}
	tests := []struct {
		name  string
		token string
		want  Reason
	}{
		{"unknown issuer", a.key.mint(t, "https://other.example.com"), ReasonUnknownIssuer},
		{"issuer with a trailing slash", a.key.mint(t, a.url()+"/"), ReasonUnknownIssuer},
		{"no iss", a.mint(t, withClaim(claimIss, nil)), ReasonUnknownIssuer},
		{"non-string iss", payload(`{"iss":5}`), ReasonUnknownIssuer},
		{"upper-case ISS only", payload(`{"ISS":"` + a.url() + `"}`), ReasonUnknownIssuer},
		{"not a JWT", "opaque-token", ReasonMalformed},
		{"payload not base64", "e30.%%%.sig", ReasonMalformed},
		{"payload not JSON", payload(`not json`), ReasonMalformed},
		{"payload not an object", payload(`["iss"]`), ReasonMalformed},
		{"empty", "", ReasonMalformed},
		{"too long", strings.Repeat("a", maxTokenLength+1), ReasonMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := s.Verify(context.Background(), tt.token)
			requireAuthnError(t, err, CodeInvalidToken, tt.want)
			assert.Equal(t, tt.want == ReasonMalformed, PossiblyOpaque(err))
		})
	}
}

func TestNewTrustSetRefusesTrusts(t *testing.T) {
	t.Parallel()

	const bad = "bad"
	a, b := newTSIssuer(t), newTSIssuer(t)
	mod := func(f func(*Trust)) Trust { tr := a.trust(bad); f(&tr); return tr }
	tests := []struct {
		name   string
		trusts []Trust
		bad    []string
		// code and reason are what Verify must answer for a token from issuer a.
		code   Code
		reason Reason
	}{
		{"empty ID", []Trust{mod(func(t *Trust) { t.ID = "" })}, []string{""}, CodeInvalidToken, ReasonUnknownIssuer},
		{"control character in ID", []Trust{mod(func(t *Trust) { t.ID = "a\nb" })}, []string{"a\nb"}, CodeInvalidToken, ReasonUnknownIssuer},
		{"long ID", []Trust{mod(func(t *Trust) { t.ID = strings.Repeat("a", maxTrustIDLength+1) })},
			[]string{strings.Repeat("a", maxTrustIDLength+1)}, CodeInvalidToken, ReasonUnknownIssuer},
		{"no issuer", []Trust{mod(func(t *Trust) { t.Config.Issuer = "" })}, []string{bad}, CodeInvalidToken, ReasonUnknownIssuer},
		{"templated issuer", []Trust{mod(func(t *Trust) {
			t.Config.Issuer = templatedIssuer
		})}, []string{bad}, CodeInvalidToken, ReasonUnknownIssuer},
		{"invalid config", []Trust{mod(func(t *Trust) { t.Config.Audiences = nil })}, []string{bad}, CodeInvalidToken, ReasonUnknownIssuer},
		// A transient build failure keeps a placeholder that answers unavailable.
		{"unreachable keys", []Trust{mod(func(t *Trust) { t.Config.JWKSURL = unreachableJWKSURL })}, []string{bad},
			CodeUnavailable, ReasonKeysUnavailable},
		{"shared ID refuses both", []Trust{a.trust("x"), b.trust("x")}, []string{"x", "x"}, CodeInvalidToken, ReasonUnknownIssuer},
		{"shared issuer refuses both, ignoring trailing slashes", []Trust{
			a.trust("one"), mod(func(t *Trust) { t.ID = "two"; t.Config.Issuer = a.url() + "/" }),
		}, []string{"one", "two"}, CodeInvalidToken, ReasonUnknownIssuer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// A valid trust of another issuer is installed regardless.
			other := newTSIssuer(t)
			ok := other.trust("ok")
			s, errs := NewTrustSet(context.Background(), append(tt.trusts, ok))
			t.Cleanup(s.Close)
			var ids []string
			for _, e := range errs {
				ids = append(ids, e.ID)
				assert.NotEmpty(t, e.Error())
				require.Error(t, e.Unwrap())
			}
			assert.Equal(t, tt.bad, ids)
			_, err := s.Verify(context.Background(), a.mint(t))
			requireAuthnError(t, err, tt.code, tt.reason)
			_, err = s.Verify(context.Background(), other.mint(t))
			require.NoError(t, err, "the valid trust is installed")
		})
	}
}

func TestNewTrustSetGuards(t *testing.T) {
	t.Parallel()

	const (
		idp   = "https://idp.example.com"
		other = "https://other.example.com"
	)
	key := mintRSA(t, "k1")
	pt := func(id, iss string) Trust { return providerTrust(id, iss, key) }
	jwks := newTSIssuer(t)
	shared := pt("p", jwks.url())
	shared.Config.InsecureAllowHTTP = true
	const (
		reserved = "is reserved"
		pOnly    = "only ProviderOnly"
	)
	tests := []struct {
		name   string
		trusts []Trust
		opts   []SetOption
		bad    []string
		routed []string
		// wantErr maps each refused trust ID to the text its error must carry.
		wantErr map[string]string
	}{
		{"reserved exact match", []Trust{pt("a", idp), pt("b", other)},
			[]SetOption{WithReservedIssuers(idp)}, []string{"a"}, []string{other},
			map[string]string{"a": reserved}},
		{"reserved with slash, trust without", []Trust{pt("a", idp)},
			[]SetOption{WithReservedIssuers(idp + "/")}, []string{"a"}, nil,
			map[string]string{"a": reserved}},
		{"reserved without slash, trust with", []Trust{pt("a", idp+"//")},
			[]SetOption{WithReservedIssuers(idp)}, []string{"a"}, nil,
			map[string]string{"a": reserved}},
		{"case difference is not matched", []Trust{pt("a", "https://IDP.example.com")},
			[]SetOption{WithReservedIssuers(idp)}, nil, []string{"https://IDP.example.com"}, nil},
		{"calls accumulate", []Trust{pt("a", idp), pt("b", other), pt("c", "https://third.example.com")},
			[]SetOption{WithReservedIssuers(idp), WithReservedIssuers(other)}, []string{"a", "b"},
			[]string{"https://third.example.com"}, map[string]string{"a": reserved, "b": reserved}},
		{"reserved-refused trust does not refuse one sharing its ID", []Trust{pt("x", idp), pt("x", other)},
			[]SetOption{WithReservedIssuers(idp)}, []string{"x"}, []string{other},
			map[string]string{"x": reserved}},
		{"reserved refuses two trusts that also share an issuer",
			[]Trust{pt("a", idp), pt("b", idp+"/"), pt("c", other)},
			[]SetOption{WithReservedIssuers(idp)}, []string{"a", "b"}, []string{other},
			map[string]string{"a": reserved, "b": reserved}},
		{"provider-only refuses a JWKS trust", []Trust{jwks.trust("j"), pt("p", idp)},
			[]SetOption{WithProviderOnly()}, []string{"j"}, []string{idp},
			map[string]string{"j": pOnly}},
		{"provider-only-refused trust does not refuse one sharing its issuer", []Trust{jwks.trust("j"), shared},
			[]SetOption{WithProviderOnly()}, []string{"j"}, []string{jwks.url()},
			map[string]string{"j": pOnly}},
		{"both options", []Trust{jwks.trust("j"), pt("r", idp), pt("p", other)},
			[]SetOption{WithProviderOnly(), WithReservedIssuers(idp)}, []string{"j", "r"}, []string{other},
			map[string]string{"j": pOnly, "r": reserved}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, errs := NewTrustSet(context.Background(), tt.trusts, tt.opts...)
			t.Cleanup(s.Close)
			var ids []string
			for _, e := range errs {
				ids = append(ids, e.ID)
				assert.ErrorContains(t, &e, tt.wantErr[e.ID])
				assert.NotContains(t, e.Error(), "more than one trust")
			}
			assert.Equal(t, tt.bad, ids)
			var routed []string
			for iss := range s.routes {
				routed = append(routed, iss)
			}
			assert.ElementsMatch(t, tt.routed, routed)
		})
	}
}

func TestTrustSetNotAfter(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	now := time.Now()
	tr := a.trust("a")
	tr.NotAfter = now.Add(time.Minute)
	var mu sync.Mutex
	clock := now
	s := newSet(t, []Trust{tr}, WithClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }))

	_, err := s.Verify(context.Background(), a.mint(t))
	require.NoError(t, err)

	mu.Lock()
	clock = tr.NotAfter
	mu.Unlock()
	_, err = s.Verify(context.Background(), a.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonTrustStale)
}

func TestTrustSetProviderOnly(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "dir-1")
	const iss = "https://workload.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A canceled ctx does not matter: a ProviderOnly trust does no I/O.
	s, errs := NewTrustSet(ctx, []Trust{providerTrust("w", iss, key)})
	require.Empty(t, errs)

	assert.Nil(t, s.routes[iss].v.Load().jwksCache, "a ProviderOnly trust has no JWKS cache and no refresh goroutines")
	p, err := s.Verify(context.Background(), key.mint(t, iss))
	require.NoError(t, err)
	assert.Equal(t, "w", p.Trust.ID)
}

func TestNewTrustSetCanceledContext(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, errs := NewTrustSet(ctx, []Trust{a.trust("a")})
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	// A cancelled build ctx leaves the trust as a placeholder that answers unavailable.
	_, err := s.Verify(context.Background(), a.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
}

func TestTrustSetClose(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	s, errs := NewTrustSet(context.Background(), []Trust{a.trust("a")})
	require.Empty(t, errs)
	s.Close()
	s.Close()
	_, err := s.Verify(context.Background(), a.mint(t))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
}

func TestTrustSetCloseRacesVerify(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	s, errs := NewTrustSet(context.Background(), []Trust{a.trust("a")})
	require.Empty(t, errs)
	tok := a.mint(t)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i == 16 {
				s.Close()
			}
			_, err := s.Verify(context.Background(), tok)
			if err != nil {
				var ae *Error
				if assert.ErrorAs(t, err, &ae) {
					assert.Equal(t, CodeUnavailable, ae.Code)
				}
			}
		}()
	}
	wg.Wait()
}

func TestNewTrustSetInvalidTrustDoesNotRefuseValid(t *testing.T) {
	t.Parallel()

	a := newTSIssuer(t)
	invalid := a.trust("invalid")
	invalid.Config.Audiences = nil
	s, errs := NewTrustSet(context.Background(), []Trust{a.trust("valid"), invalid})
	t.Cleanup(s.Close)
	require.Len(t, errs, 1)
	assert.Equal(t, "invalid", errs[0].ID)
	p, err := s.Verify(context.Background(), a.mint(t))
	require.NoError(t, err)
	assert.Equal(t, "valid", p.Trust.ID)
}

func TestTrustSetConcurrentVerify(t *testing.T) {
	t.Parallel()

	a, b := newTSIssuer(t), newTSIssuer(t)
	s := newSet(t, []Trust{a.trust("a"), b.trust("b")})
	tokA, tokB := a.mint(t), b.mint(t)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok := tokA
			if i%2 == 1 {
				tok = tokB
			}
			_, err := s.Verify(context.Background(), tok)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
}

// TestTrustSetRejectsLineBreaksBeforeRouting checks that CR/LF inside a compact
// JWT segment fails as malformed (PossiblyOpaque=true) instead of being ignored
// by Go's base64 decoder and routed by iss.
func TestTrustSetRejectsLineBreaksBeforeRouting(t *testing.T) {
	t.Parallel()

	stale := newTSIssuer(t)
	tr := stale.trust("stale")
	tr.NotAfter = time.Now().Add(-time.Minute)
	s := newSet(t, []Trust{tr})

	for _, tc := range []struct {
		name string
		iss  string
		brk  string
	}{
		{name: "unknown issuer with LF in payload", iss: "https://unknown.example.com", brk: "\n"},
		{name: "unknown issuer with CR in payload", iss: "https://unknown.example.com", brk: "\r"},
		{name: "stale trust with LF in payload", iss: stale.url(), brk: "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`))
			pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"iss":%q}`, tc.iss)))
			tok := hdr + "." + pay[:4] + tc.brk + pay[4:] + ".sig"

			_, err := s.Verify(context.Background(), tok)
			requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
			assert.True(t, PossiblyOpaque(err))
		})
	}
}

func TestTrustSetSubjectFallbackPerTrust(t *testing.T) {
	t.Parallel()

	a, b, bad := newTSIssuer(t), newTSIssuer(t), newTSIssuer(t)
	ta := a.trust("with-fallback")
	ta.Config.SubjectFallbackClaims = []string{clientAZP, clientCIDClaim, clientIDClaim}
	tb := b.trust("strict-sub")
	tBad := bad.trust("invalid-fallback")
	tBad.Config.SubjectFallbackClaims = []string{claimSub}

	s, trustErrs := NewTrustSet(context.Background(), []Trust{ta, tb, tBad})
	t.Cleanup(s.Close)

	require.Len(t, trustErrs, 1)
	assert.Equal(t, "invalid-fallback", trustErrs[0].ID)
	assert.NotErrorIs(t, &trustErrs[0], ErrTrustUnavailable, "invalid SubjectFallbackClaims must fail permanently, not as a placeholder")

	ctx := context.Background()

	// Trust A accepts token without sub via configured fallback order.
	p, err := s.Verify(ctx, a.mint(t, withoutClaim(claimSub), withClaim(clientCIDClaim, "svc-a"), withClaim(clientIDClaim, "svc-a-id")))
	require.NoError(t, err)
	assert.Equal(t, "with-fallback", p.Trust.ID)
	assert.Equal(t, "svc-a", p.Subject)
	assert.Equal(t, clientCIDClaim, p.SubjectClaim)
	_, hasSub := p.Claims[claimSub]
	assert.False(t, hasSub)

	// Trust A still prefers sub when present, and SubjectClaim distinguishes a
	// user sub from a fallback claim carrying the same string value.
	userP, err := s.Verify(ctx, a.mint(t, withClaim(claimSub, "shared-id"), withClaim(clientAZP, "other-client")))
	require.NoError(t, err)
	assert.Equal(t, "shared-id", userP.Subject)
	assert.Equal(t, claimSub, userP.SubjectClaim)

	machineP, err := s.Verify(ctx, a.mint(t, withoutClaim(claimSub), withClaim(clientAZP, "shared-id")))
	require.NoError(t, err)
	assert.Equal(t, userP.Issuer, machineP.Issuer)
	assert.Equal(t, userP.Subject, machineP.Subject)
	assert.Equal(t, clientAZP, machineP.SubjectClaim)
	assert.NotEqual(t, userP.SubjectClaim, machineP.SubjectClaim)

	// Trust A still refuses empty sub even when azp is present.
	_, err = s.Verify(ctx, a.mint(t, withClaim(claimSub, ""), withClaim(clientAZP, "svc-a")))
	requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)

	// Trust B (default) still rejects missing sub even when client claims are present.
	_, err = s.Verify(ctx, b.mint(t, withoutClaim(claimSub), withClaim(clientAZP, "svc-b"), withClaim(clientIDClaim, "svc-b")))
	requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)

	// Rejected invalid trust is not installed in the set.
	_, err = s.Verify(ctx, bad.mint(t))
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownIssuer)
}
