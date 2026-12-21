// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test-only constants for claim names/values used repeatedly across cases.
const (
	testHeaderWithoutTyp     = `{"alg":"RS256","kid":"k1"}`
	testHeaderExtraDeniedTyp = `{"alg":"RS256","kid":"k1","typ":"` + typExtraDenied + `"}`
	testHeaderAccessTokenTyp = `{"alg":"RS256","kid":"k1","typ":"` + typAccessToken + `"}`

	claimIss = "iss"
	claimAud = "aud"
	claimIat = "iat"
	claimExp = "exp"

	testSubject = "alice"
	testAPIAud  = "https://api.example.com"
	// testToken is a syntactically-JWT-shaped bearer token used for ParseBearer
	// cases (it is never cryptographically valid; ParseBearer only extracts).
	testToken = "abc.def.ghi"
)

// --- key minting -----------------------------------------------------------

type rsaPair struct {
	priv *rsa.PrivateKey
	jwk  jwk.Key
}

type ecPair struct {
	priv *ecdsa.PrivateKey
	jwk  jwk.Key
}

func mintRSA(t *testing.T, kid string) rsaPair {
	t.Helper()
	return mintRSABits(t, kid, 2048)
}

// mintRSABits mints an RSA pair with an explicit modulus size.
//
// The size must be at least 2048: jwk.Import validates the modulus (jwx >=
// 3.2.0), so a shorter key cannot be turned into a jwk.Key at all. Use
// mintRawRSA to exercise the RFC 7518 §3.3 strength floor.
func mintRSABits(t *testing.T, kid string, bits int) rsaPair {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	pub, err := jwk.Import[jwk.Key](&priv.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
	return rsaPair{priv: priv, jwk: pub}
}

// mintRawRSA generates an RSA pair of the given size plus a token signed with
// it, WITHOUT importing the public key as a JWK.
//
// This exists because jwx >= 3.2.0 validates the modulus inside both jwk.Import
// and jwk.Parse, so a sub-2048-bit key cannot become a jwk.Key by any public
// route. The strength floor is therefore only reachable through the KeyProvider
// path, which takes raw crypto keys and never goes through jwk — and that is
// also the only path where this package's own floor still does work jwx does
// not: on the JWKS path jwx rejects the key material itself, leaving only a
// placeholder that this package filters as rejectExport.
func mintRawRSA(t *testing.T, kid string, bits int, issuer string) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	token := sign(t, mintSpec{
		method:      jwt.SigningMethodRS256,
		key:         priv,
		kid:         kid,
		claims:      defaultClaims(issuer),
		extraHeader: map[string]any{},
	})
	return priv, token
}

func mintEC(t *testing.T, kid string) ecPair {
	t.Helper()
	return mintECCurve(t, kid, elliptic.P256())
}

func mintECCurve(t *testing.T, kid string, curve elliptic.Curve) ecPair {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	pub, err := jwk.Import[jwk.Key](&priv.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, kid))
	return ecPair{priv: priv, jwk: pub}
}

// --- JWKS-serving test server ----------------------------------------------

// jwksServer serves a JWKS built from the given keys and counts fetches.
type jwksServer struct {
	srv *httptest.Server
	set *atomic.Pointer[jwk.Set]
	// hits counts JWKS fetches, so tests can assert exactly one refresh.
	hits *atomic.Int32
	// override, when set, replaces the default JWKS-serving behavior for the
	// next requests. This indirection (rather than swapping
	// srv.Config.Handler after the server is already serving) avoids a data
	// race: http.Server reads Config.Handler per connection, and a keep-alive
	// connection left over from construction's JWKS fetch can race a later
	// assignment to that field.
	override *atomic.Pointer[http.HandlerFunc]
}

func newJWKSServer(t *testing.T, keys ...jwk.Key) *jwksServer {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		require.NoError(t, set.AddKey(k))
	}
	js := &jwksServer{
		set:      &atomic.Pointer[jwk.Set]{},
		hits:     &atomic.Int32{},
		override: &atomic.Pointer[http.HandlerFunc]{},
	}
	js.set.Store(&set)
	js.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := js.override.Load(); h != nil {
			(*h)(w, r)
			return
		}
		js.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		data, err := json.Marshal(*js.set.Load())
		require.NoError(t, err)
		_, _ = w.Write(data)
	}))
	t.Cleanup(js.srv.Close)
	return js
}

// settle waits for a freshly-constructed Validator's JWKS fetches to
// quiesce. NewValidator's init registers the JWKS URL with
// jwk.WithWaitReady(false) AND performs an explicit synchronous Refresh, so
// construction can cause one or two fetches (the async Register fetch races
// the synchronous Refresh and usually loses, but not always). Call this
// after NewValidator returns and before taking a baseline js.hits snapshot,
// so a delta assertion measures only fetches caused by the test body, not a
// straggling construction fetch that lands late under load.
func (js *jwksServer) settle(t *testing.T) {
	t.Helper()
	last := int32(-1)
	require.Eventually(t, func() bool {
		cur := js.hits.Load()
		stable := cur == last
		last = cur
		return stable
	}, 2*time.Second, 100*time.Millisecond, "JWKS hit count never settled after construction")
}

// setOverride installs h as the server's next-request handler, replacing the
// default JWKS-serving behavior. Pass nil to clear it.
func (js *jwksServer) setOverride(h http.HandlerFunc) {
	if h == nil {
		js.override.Store(nil)
		return
	}
	js.override.Store(&h)
}

// configFor returns a Config pointed at the JWKS server.
func (js *jwksServer) configFor() Config {
	cfg := validConfig()
	cfg.Issuer = js.srv.URL
	cfg.JWKSURL = js.srv.URL + "/jwks.json"
	cfg.InsecureAllowHTTP = true
	// httptest servers listen on loopback, which the default client's dial guard
	// blocks. A localhost issuer is exactly the case AllowPrivateIP exists for.
	cfg.AllowPrivateIP = true
	return cfg
}

// rotate swaps the served JWKS for the given keys (simulating key rotation).
func (js *jwksServer) rotate(t *testing.T, keys ...jwk.Key) {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		require.NoError(t, set.AddKey(k))
	}
	js.set.Store(&set)
}

// --- token minting ---------------------------------------------------------

// mintOption mutates claims or signing-key choice before signing.
type mintOption func(*mintSpec)

type mintSpec struct {
	claims jwt.MapClaims
	method jwt.SigningMethod
	key    any
	kid    string
	// extraHeader is merged into the token header (e.g. crit).
	extraHeader map[string]any
}

func withClaim(k string, v any) mintOption {
	return func(s *mintSpec) { s.claims[k] = v }
}

func withoutClaim(k string) mintOption {
	return func(s *mintSpec) { delete(s.claims, k) }
}

func withMethod(m jwt.SigningMethod, key any) mintOption {
	return func(s *mintSpec) { s.method = m; s.key = key }
}

// withKid overrides the kid written into the token header. An empty string
// produces a kid-less token.
func withKid(kid string) mintOption {
	return func(s *mintSpec) { s.kid = kid }
}

func withHeader(k string, v any) mintOption {
	return func(s *mintSpec) { s.extraHeader[k] = v }
}

// sign builds and signs the token described by spec.
func sign(t *testing.T, spec mintSpec) string {
	t.Helper()
	tok := jwt.NewWithClaims(spec.method, spec.claims)
	if spec.kid != "" {
		tok.Header["kid"] = spec.kid
	}
	for k, v := range spec.extraHeader {
		tok.Header[k] = v
	}
	signed, err := tok.SignedString(spec.key)
	require.NoError(t, err)
	return signed
}

// signRaw signs the given header and payload bytes exactly as given: each
// segment is base64url-encoded (no padding) without re-marshalling, so repeated
// JSON names and invalid UTF-8 survive into the token. jwt.MapClaims cannot
// represent such payloads, which is why tests that need them use this instead
// of sign.
func signRaw(t *testing.T, method jwt.SigningMethod, key any, header, payload []byte) string {
	t.Helper()
	signingString := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	sig, err := method.Sign(signingString, key)
	require.NoError(t, err)
	return signingString + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func defaultClaims(issuer string) jwt.MapClaims {
	return jwt.MapClaims{
		claimIss: issuer,
		claimSub: testSubject,
		claimAud: testAPIAud,
		claimIat: time.Now().Unix(),
		claimExp: time.Now().Add(time.Hour).Unix(),
	}
}

// mint signs a token with the RSA key. The token kid defaults to the key's
// JWK kid.
func (rp rsaPair) mint(t *testing.T, issuer string, opts ...mintOption) string {
	t.Helper()
	kid, _ := rp.jwk.KeyID()
	spec := mintSpec{
		method:      jwt.SigningMethodRS256,
		key:         rp.priv,
		kid:         kid,
		claims:      defaultClaims(issuer),
		extraHeader: map[string]any{},
	}
	for _, o := range opts {
		o(&spec)
	}
	return sign(t, spec)
}

func (ep ecPair) mint(t *testing.T, issuer string, opts ...mintOption) string {
	t.Helper()
	kid, _ := ep.jwk.KeyID()
	spec := mintSpec{
		method:      jwt.SigningMethodES256,
		key:         ep.priv,
		kid:         kid,
		claims:      defaultClaims(issuer),
		extraHeader: map[string]any{},
	}
	for _, o := range opts {
		o(&spec)
	}
	return sign(t, spec)
}

// requireAuthnError asserts err is an *Error with the given code/reason.
func requireAuthnError(t *testing.T, err error, code Code, reason Reason) {
	t.Helper()
	require.Error(t, err)
	var authnErr *Error
	require.ErrorAs(t, err, &authnErr, "error must be an *Error")
	assert.Equal(t, code, authnErr.Code, "error code")
	assert.Equal(t, reason, authnErr.Reason, "error reason")
}

// --- Validate: acceptance --------------------------------------------------

func TestValidateAcceptance(t *testing.T) {
	t.Parallel()

	t.Run("valid RS256 yields correct principal", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL, withClaim("name", "Alice"))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, js.srv.URL, p.Issuer)
		assert.Equal(t, testSubject, p.Subject)
		assert.Equal(t, "Alice", p.Name)
		assert.NotEmpty(t, p.Claims)
		assert.Equal(t, testSubject, p.Claims[claimSub])
	})

	t.Run("valid ES256 accepted", func(t *testing.T) {
		t.Parallel()
		ecKey := mintEC(t, "ec-1")
		js := newJWKSServer(t, ecKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := ecKey.mint(t, js.srv.URL)
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, testSubject, p.Subject)
	})

	t.Run("valid ES384 with P-384 key accepted", func(t *testing.T) {
		t.Parallel()
		ecKey := mintECCurve(t, "ec-p384", elliptic.P384())
		js := newJWKSServer(t, ecKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := ecKey.mint(t, js.srv.URL, withMethod(jwt.SigningMethodES384, ecKey.priv))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, testSubject, p.Subject)
	})

	t.Run("valid ES512 with P-521 key accepted", func(t *testing.T) {
		t.Parallel()
		ecKey := mintECCurve(t, "ec-p521", elliptic.P521())
		js := newJWKSServer(t, ecKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := ecKey.mint(t, js.srv.URL, withMethod(jwt.SigningMethodES512, ecKey.priv))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, testSubject, p.Subject)
	})

	t.Run("valid PS256 accepted", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL, withMethod(jwt.SigningMethodPS256, rsaKey.priv))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, testSubject, p.Subject)
	})

	t.Run("kid-less token against multi-key JWKS", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		other := mintRSA(t, "rsa-2")
		// The signing key is published with no kid so the token's kid-less
		// header matches it.
		noKid, err := jwk.Import[jwk.Key](&rsaKey.priv.PublicKey)
		require.NoError(t, err)
		js := newJWKSServer(t, noKid, other.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL, withKid(""))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, testSubject, p.Subject)
	})

	t.Run("aud as bare string", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL, withClaim(claimAud, testAPIAud))
		_, err = v.Validate(context.Background(), token)
		require.NoError(t, err)
	})

	t.Run("aud as array any-match", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		cfg := js.configFor()
		cfg.Audiences = []string{"https://api-a.example.com", testAPIAud}
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimAud, []string{"https://unrelated.example.com", testAPIAud}))
		_, err = v.Validate(context.Background(), token)
		require.NoError(t, err)
	})

	t.Run("far-future exp not truncated", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		cfg := js.configFor()
		cfg.MaxTokenLifetime = 100 * 365 * 24 * time.Hour // 100y
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		farFuture := time.Now().Add(50 * 365 * 24 * time.Hour).Unix()
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimExp, farFuture))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "a far-future exp must not be truncated by the decoder")
		assert.Equal(t, testSubject, p.Subject)
	})

	t.Run("two keys same kid: correct one is tried", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "shared-kid")
		other := mintRSA(t, "shared-kid") // same kid, different key
		js := newJWKSServer(t, other.jwk, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL)
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "golang-jwt must iterate all same-kid candidates")
		assert.Equal(t, testSubject, p.Subject)
	})
}

// --- Validate: rejection ---------------------------------------------------

func TestValidateRejection(t *testing.T) {
	t.Parallel()

	// newValidatorWithKey is the common setup: one RSA key, one validator.
	setup := func(t *testing.T) (rsaPair, *jwksServer, *Validator) {
		t.Helper()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)
		// The "HS256 rejected" subtest below snapshots js.hits as a baseline;
		// settle construction's fetches first so that baseline is stable.
		js.settle(t)
		return rsaKey, js, v
	}

	t.Run("alg none rejected", func(t *testing.T) {
		t.Parallel()
		_, js, v := setup(t)
		// Hand-craft an alg:none token; golang-jwt refuses to sign with
		// SigningMethodNone unless the unsafe magic key is used.
		claims := jwt.MapClaims{
			claimIss: js.srv.URL, claimSub: testSubject, claimAud: testAPIAud,
			claimIat: time.Now().Unix(), claimExp: time.Now().Add(time.Hour).Unix(),
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
		token, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
		require.NoError(t, err)

		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnsupportedAlg)
	})

	t.Run("HS256 rejected (algorithm confusion)", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		claims := jwt.MapClaims{
			claimIss: js.srv.URL, claimSub: testSubject, claimAud: testAPIAud,
			claimIat: time.Now().Unix(), claimExp: time.Now().Add(time.Hour).Unix(),
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		// The real confusion attack: the attacker signs with the server's
		// PUBLIC key bytes as the HMAC secret, expecting the verifier to use
		// that same public key as the HMAC secret. Rejection must happen at
		// the alg gate, before any key material is consulted.
		pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.priv.PublicKey)
		require.NoError(t, err)
		token, err := tok.SignedString(pubDER)
		require.NoError(t, err)

		hitsBefore := js.hits.Load()
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnsupportedAlg)
		assert.Equal(t, hitsBefore, js.hits.Load(),
			"an off-allowlist alg must be rejected before any JWKS fetch")
	})

	t.Run("wrong issuer rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, _, v := setup(t)
		token := rsaKey.mint(t, "https://evil.example.com")
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonIssuer)
	})

	t.Run("whitespace-padded issuer rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		// "https://idp \n" must NOT be trimmed to match; iss is byte-exact.
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimIss, js.srv.URL+" \n"))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonIssuer)
	})

	t.Run("wrong audience rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimAud, "https://other.example.com"))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonAudience)
	})

	t.Run("expired token rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimExp, time.Now().Add(-2*time.Hour).Unix()),
			withClaim(claimIat, time.Now().Add(-3*time.Hour).Unix()))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
	})

	t.Run("nbf in future rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim("nbf", time.Now().Add(2*time.Hour).Unix()))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonNotYetValid)
	})

	t.Run("bad signature rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		// Sign with a DIFFERENT key than the one the server publishes, but the
		// same kid, so the lookup finds the key and the signature check fails.
		other := mintRSA(t, "rsa-1")
		token := rsaKey.mint(t, js.srv.URL, withMethod(jwt.SigningMethodRS256, other.priv))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonSignature)
	})

	t.Run("crit header rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		// RFC 7515 §4.1.11: we understand NO crit extensions, so any crit
		// member must be rejected.
		token := rsaKey.mint(t, js.srv.URL, withHeader("crit", []string{claimExp}))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonCriticalHeader)
	})

	t.Run("crit header with control characters is rejected without leaking them into the log-safe error", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		// crit is attacker-controlled and unverified; a crafted member must not
		// reach Error() unescaped (CR/LF would forge log lines).
		token := rsaKey.mint(t, js.srv.URL, withHeader("crit", []string{"exp\r\nSet-Cookie: pwned=1"}))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonCriticalHeader)
		assert.NotContains(t, err.Error(), "\r")
		assert.NotContains(t, err.Error(), "\n")
	})

	t.Run("exp-iat exceeds MaxTokenLifetime rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		cfg := js.configFor()
		cfg.MaxTokenLifetime = time.Hour
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimIat, time.Now().Unix()),
			withClaim(claimExp, time.Now().Add(2*time.Hour).Unix()))
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonLifetime)
	})

	t.Run("exp-iat exactly MaxTokenLifetime accepted", func(t *testing.T) {
		t.Parallel()
		// Boundary: checkLifetime rejects only spans STRICTLY greater than
		// MaxTokenLifetime, so a span exactly equal to it must be accepted
		// (an inverted comparison would reject this token). Pin the iat to
		// 'now' once so exp-iat is exactly the bound at any validation time.
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		cfg := js.configFor()
		cfg.MaxTokenLifetime = 2 * time.Hour
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		now := time.Now()
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimIat, now.Unix()),
			withClaim(claimExp, now.Add(2*time.Hour).Unix()))
		_, err = v.Validate(context.Background(), token)
		require.NoError(t, err, "a lifetime exactly equal to MaxTokenLifetime must be accepted")
	})

	t.Run("missing iat skips MaxTokenLifetime check", func(t *testing.T) {
		t.Parallel()
		// The exp-iat span here (7 days) WOULD exceed MaxTokenLifetime if iat
		// were present, but a token without iat must skip the lifetime check
		// entirely (many IdPs omit it; validate.go checkLifetime).
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		cfg := js.configFor()
		cfg.MaxTokenLifetime = time.Hour
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		token := rsaKey.mint(t, js.srv.URL,
			withoutClaim(claimIat),
			withClaim(claimExp, time.Now().Add(7*24*time.Hour).Unix()))
		_, err = v.Validate(context.Background(), token)
		require.NoError(t, err, "a token without iat must skip the lifetime check")
	})

	t.Run("missing sub rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL, withoutClaim(claimSub))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)
	})

	t.Run("empty sub rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimSub, ""))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)
	})

	t.Run("EC key not selected for RS256 token", func(t *testing.T) {
		t.Parallel()
		// The token carries kid "rsa-1" but the server publishes ONLY an EC
		// key under that kid. The kty backstop must filter the EC key out of
		// the candidate set (an EC key handed to an RS256 verify would be a
		// confused verification). The key IS present under that kid, just
		// unusable, so the result is key_unsupported rather than unknown_kid —
		// the distinction that tells an operator to look at the key, not the kid.
		ecKey := mintEC(t, "rsa-1")
		js := newJWKSServer(t, ecKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		rsaKey := mintRSA(t, "rsa-1")
		token := rsaKey.mint(t, js.srv.URL)
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	})

	t.Run("P-384 key not selected for ES256 token (curve confusion)", func(t *testing.T) {
		t.Parallel()
		// The ES256 token's kid resolves to a P-384 key. The curve backstop
		// (curveMatchesAlg) must filter it BEFORE verify: a "curveMatchesAlg
		// returns true" mutant would hand the P-384 key to the ES256 verify
		// path instead of rejecting here.
		wrongCurve := mintECCurve(t, "ec-1", elliptic.P384())
		js := newJWKSServer(t, wrongCurve.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		signing := mintEC(t, "ec-1")
		token := signing.mint(t, js.srv.URL)
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	})

	t.Run("RSA key not selected for ES256 token", func(t *testing.T) {
		t.Parallel()
		// The ES256 token's kid resolves to an RSA key; the kty backstop must
		// filter it out of the candidate set before any verify attempt.
		rsaKey := mintRSA(t, "ec-1")
		js := newJWKSServer(t, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		ecKey := mintEC(t, "ec-1")
		token := ecKey.mint(t, js.srv.URL)
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	})

	t.Run("signed token without alg header is unsupported_alg", func(t *testing.T) {
		t.Parallel()
		_, js, v := setup(t)
		// Sign a real RS256 token, then strip alg from the (now unsigned)
		// header. Per errors.go a missing alg is ReasonUnsupportedAlg, not
		// ReasonMalformed; unverifiedAlg must return "" (not an error) here.
		rsaKey := mintRSA(t, "rsa-1")
		signed := rsaKey.mint(t, js.srv.URL)
		parts := strings.Split(signed, ".")
		require.Len(t, parts, 3)
		hdr, err := jwt.NewParser().DecodeSegment(parts[0])
		require.NoError(t, err)
		var header map[string]any
		require.NoError(t, json.Unmarshal(hdr, &header))
		delete(header, "alg")
		rawHdr, err := json.Marshal(header)
		require.NoError(t, err)
		token := base64.RawURLEncoding.EncodeToString(rawHdr) + "." + parts[1] + "." + parts[2]

		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnsupportedAlg)
	})

	t.Run("kid-less token with no alg-eligible key is key_unsupported", func(t *testing.T) {
		t.Parallel()
		// The JWKS holds only a P-256 EC key, ineligible for the RS256 token,
		// so the candidate set is empty. Without a kid every key is examined and
		// every one is rejected, so the filter can say WHY — which beats the
		// previous behaviour of falling through to an empty VerificationKeySet
		// and reporting ReasonSignature for a token whose signature was never
		// checked against anything.
		ecKey := mintEC(t, "ec-1")
		js := newJWKSServer(t, ecKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		rsaKey := mintRSA(t, "rsa-1")
		token := rsaKey.mint(t, js.srv.URL, withKid(""))
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	})

	t.Run("kid matching only an ineligible key is key_unsupported, with no fetch", func(t *testing.T) {
		t.Parallel()
		// The token carries a kid that MATCHES a key in the JWKS, but that key is
		// ineligible for the token's alg. This used to fire the unknown-kid
		// recovery — a JWKS fetch and a negative-cache entry — and then report
		// unknown_kid, which is doubly wrong: the kid is known, and refreshing
		// cannot change a key's type or strength.
		//
		// It now reports key_unsupported immediately and performs NO fetch at
		// all. The absence of the fetch is the point: an unusable key is a
		// permanent condition, so paying a network round-trip per request for it
		// was pure waste.
		ecKey := mintEC(t, "ec-1")
		js := newJWKSServer(t, ecKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)
		js.settle(t)
		baseline := js.hits.Load()

		rsaKey := mintRSA(t, "ec-1")
		token := rsaKey.mint(t, js.srv.URL)
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
		assert.Equal(t, baseline, js.hits.Load(),
			"an ineligible key is permanent: it must not trigger a recovery fetch")

		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
		assert.Equal(t, baseline, js.hits.Load(), "still no fetch on a repeat attempt")
	})

	t.Run("use eligibility", func(t *testing.T) {
		t.Parallel()
		// RFC 7517 §4.2 makes use optional, but a present value must be
		// honoured: only an absent use or exactly "sig" is eligible. "enc" and
		// any other value (a typo, a non-standard use) are not.
		tests := []struct {
			name    string
			use     string // "" means don't set use at all
			wantErr bool
			// errSubstr is what the failure must name. "enc" is a value jwx
			// itself recognizes as a valid (if wrong) key usage, so the key
			// survives JWKS parsing intact and this package's own use check
			// rejects it by name. "foo" is not a registered key usage value
			// (jwk.RegisterKeyUsage), so jwx rejects it as unparseable while
			// decoding the JWKS response — the key never survives to reach
			// this package's use check at all, and comes out as an
			// unsupported/undecodable placeholder instead.
			errSubstr string
		}{
			{name: "absent use is eligible", use: ""},
			{name: "sig is eligible", use: "sig"},
			{name: "enc is ineligible", use: "enc", wantErr: true, errSubstr: "use"},
			{name: "arbitrary value is ineligible", use: "foo", wantErr: true, errSubstr: "decoded"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				key := mintRSA(t, "key")
				if tt.use != "" {
					require.NoError(t, key.jwk.Set(jwk.KeyUsageKey, tt.use))
				}
				js := newJWKSServer(t, key.jwk)
				v, err := NewValidator(context.Background(), js.configFor())
				require.NoError(t, err)
				t.Cleanup(v.Close)

				token := key.mint(t, js.srv.URL)
				_, err = v.Validate(context.Background(), token)
				if tt.wantErr {
					// The key is present under that kid but not published for
					// verification, so the failure names the specific problem
					// instead of implying the kid is unknown.
					requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
					assert.Contains(t, err.Error(), tt.errSubstr)
					return
				}
				require.NoError(t, err)
			})
		}
	})

	t.Run("unknown kid after refresh is unknown_kid", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)

		stranger := mintRSA(t, "stranger")
		token := stranger.mint(t, js.srv.URL)
		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
	})
}

// TestValidateRequiredClaimMissing covers FIX 1: a signed JWT missing iss,
// aud, or exp (or carrying a wrong-type aud) raises
// jwt.ErrTokenRequiredClaimMissing, which must map to a per-claim reason —
// never ReasonMalformed. The CodeInvalidToken+ReasonMalformed pair is the
// load-bearing introspection-fallback trigger (errors.go), so a signed token
// that only fails a claim policy must NOT feed introspection.
func TestValidateRequiredClaimMissing(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	tests := []struct {
		name       string
		mutate     func(*mintSpec)
		wantReason Reason
	}{
		{
			name:       "missing iss maps to ReasonIssuer",
			mutate:     func(s *mintSpec) { delete(s.claims, claimIss) },
			wantReason: ReasonIssuer,
		},
		{
			name:       "missing aud maps to ReasonAudience",
			mutate:     func(s *mintSpec) { delete(s.claims, claimAud) },
			wantReason: ReasonAudience,
		},
		{
			name:       "missing exp maps to ReasonExpirationMissing",
			mutate:     func(s *mintSpec) { delete(s.claims, claimExp) },
			wantReason: ReasonExpirationMissing,
		},
		{
			// accept refuses a wrong-type aud as ReasonAudience, not
			// ReasonMalformed.
			name:       "wrong-type aud (number) maps to ReasonAudience",
			mutate:     func(s *mintSpec) { s.claims[claimAud] = 12345 },
			wantReason: ReasonAudience,
		},
		{
			name:       "wrong-type aud (object) maps to ReasonAudience",
			mutate:     func(s *mintSpec) { s.claims[claimAud] = map[string]any{"x": 1} },
			wantReason: ReasonAudience,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			token := rsaKey.mint(t, js.srv.URL, tt.mutate)
			_, err := v.Validate(context.Background(), token)
			requireAuthnError(t, err, CodeInvalidToken, tt.wantReason)
			assert.NotEqual(t, ReasonMalformed, err.(*Error).Reason,
				"a missing required claim must NOT map to ReasonMalformed (introspection trigger)")
		})
	}
}

// TestValidateWrongTypedClaim covers FIX 1: a signed JWT whose iss/exp/iat
// claim carries the wrong JSON type raises jwt.ErrInvalidType, which
// mapParseError's default arm must map to ReasonInvalidClaims — never
// ReasonMalformed, which is the load-bearing introspection-fallback trigger
// (errors.go). A wrong-typed claim on an otherwise-signed JWT is a
// claim-policy failure, not a possibly-opaque token worth introspecting.
func TestValidateWrongTypedClaim(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	tests := []struct {
		name   string
		mutate func(*mintSpec)
	}{
		{name: "iss as number", mutate: func(s *mintSpec) { s.claims[claimIss] = 12345 }},
		{name: "iss as array", mutate: func(s *mintSpec) { s.claims[claimIss] = []string{"a", "b"} }},
		{name: "iss as object", mutate: func(s *mintSpec) { s.claims[claimIss] = map[string]any{"x": 1} }},
		{name: "exp as string", mutate: func(s *mintSpec) { s.claims[claimExp] = "not-a-number" }},
		{name: "iat as string", mutate: func(s *mintSpec) { s.claims[claimIat] = "not-a-number" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			token := rsaKey.mint(t, js.srv.URL, tt.mutate)
			_, err := v.Validate(context.Background(), token)
			requireAuthnError(t, err, CodeInvalidToken, ReasonInvalidClaims)
			assert.NotEqual(t, ReasonMalformed, err.(*Error).Reason,
				"a wrong-typed claim on a signed JWT must NOT map to ReasonMalformed (introspection trigger)")
			assert.Contains(t, err.Error(), "token claims are invalid: \"",
				"parser text must be quoted")
		})
	}
}

// TestMapParseErrorMalformedIsQuoted checks that the malformed arm quotes
// parser text, which can carry attacker-controlled bytes, and does not expose
// the upstream sentinel to callers.
func TestMapParseErrorMalformedIsQuoted(t *testing.T) {
	t.Parallel()

	err := mapParseError(fmt.Errorf("a\nb: %w", jwt.ErrTokenMalformed), false)
	requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
	assert.NotContains(t, err.Error(), "\n")
	assert.Contains(t, err.Error(), `token payload is not a valid claim set: "a\nb`)
	assert.False(t, errors.Is(err, jwt.ErrTokenMalformed))
}

// --- H1 unknown-kid recovery ----------------------------------------------

// TestUnknownKidRecovery covers H1: an unknown kid triggers exactly one JWKS
// refresh and then succeeds once the key is present post-rotation; a second
// unknown kid within the negative-cache TTL does NOT re-fetch.
func TestUnknownKidRecovery(t *testing.T) {
	t.Parallel()

	oldKey := mintRSA(t, "old")
	js := newJWKSServer(t, oldKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// Baseline: how many fetches construction caused. Settle first: Register
	// with WithWaitReady(false) starts its own async fetch in addition to
	// init's synchronous Refresh, so construction may perform one or two
	// fetches. Without settling, a straggling async fetch can land during the
	// test body and inflate the delta below.
	js.settle(t)
	baseline := js.hits.Load()
	require.Positive(t, baseline, "construction must fetch the JWKS")

	// Rotate: the new key is published under a NEW kid.
	newKey := mintRSA(t, "new")
	js.rotate(t, newKey.jwk)

	// A token signed by the new key has an unknown kid in the CACHED set. The
	// keyfunc must trigger exactly one refresh, re-resolve, and succeed.
	token := newKey.mint(t, js.srv.URL)
	p, err := v.Validate(context.Background(), token)
	require.NoError(t, err, "unknown kid must trigger exactly one refresh, then succeed post-rotation")
	assert.Equal(t, testSubject, p.Subject)

	afterRecovery := js.hits.Load()
	// baseline was taken after settle(t), so it already reflects both of
	// construction's possible fetches; recovery adds exactly one more:
	// refreshOnce is synchronous, so a single Validate performs exactly one
	// refresh fetch.
	assert.Equal(t, int32(1), afterRecovery-baseline,
		"exactly one recovery refresh fetch beyond the construction baseline")

	// A second, distinct unknown kid within the negative-cache TTL must NOT
	// re-fetch: the first unknown-kid recovery above refreshed the cache, and
	// this kid is now recorded negatively.
	stranger := mintRSA(t, "stranger")
	strangerToken := stranger.mint(t, js.srv.URL)
	_, err = v.Validate(context.Background(), strangerToken)
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)

	afterStranger := js.hits.Load()
	// The stranger kid triggers one refresh (it's a NEW kid, not yet
	// negatively cached), then is recorded negatively. A repeat of the SAME
	// stranger kid must NOT re-fetch.
	_, err = v.Validate(context.Background(), strangerToken)
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
	assert.Equal(t, afterStranger, js.hits.Load(),
		"a repeat of an already-failed kid within the TTL must not re-fetch")
}

// TestUnknownKidRefreshFloorPropagatesOutage proves that a failed unknown-kid
// refresh propagates 503 to subsequent callers within refreshFloor rather than
// falling through to 401 unknown_kid.
func TestUnknownKidRefreshFloorPropagatesOutage(t *testing.T) {
	t.Parallel()

	good := mintRSA(t, "good")
	js := newJWKSServer(t, good.jwk)
	v, err := NewValidator(t.Context(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)
	js.settle(t)
	baseline := js.hits.Load()

	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		js.hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	token := good.mint(t, js.srv.URL, withKid("missing-during-outage"))

	_, err = v.Validate(t.Context(), token)
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	require.Equal(t, baseline+1, js.hits.Load())

	setLastRefresh(v, time.Now())
	_, err = v.Validate(t.Context(), token)
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
	assert.Equal(t, baseline+1, js.hits.Load(), "floor must suppress re-fetch while preserving the 503 outage error")
}

// TestUnknownKIDFallbackCachedMissDoesNotBlockOnRefresh proves that a
// negative-cached kid falls back directly on the cached JWKS without waiting
// on refreshMu while an uncached kid is blocked in a slow JWKS fetch.
func TestUnknownKIDFallbackCachedMissDoesNotBlockOnRefresh(t *testing.T) {
	t.Parallel()

	good := mintRSA(t, "good")
	js := newJWKSServer(t, good.jwk)
	cfg := js.configFor()
	cfg.UnknownKIDFallback = true
	v, err := NewValidator(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)
	js.settle(t)

	cached := good.mint(t, cfg.Issuer, withKid("cached"))
	_, err = v.Validate(t.Context(), cached)
	require.NoError(t, err)
	require.True(t, v.knownBadKID("cached"))

	jwksBody, err := json.Marshal(struct {
		Keys []jwk.Key `json:"keys"`
	}{Keys: []jwk.Key{good.jwk}})
	require.NoError(t, err)

	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})
	var startOnce sync.Once
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFetch) }) }
	t.Cleanup(release)

	baseline := js.hits.Load()
	js.setOverride(func(w http.ResponseWriter, r *http.Request) {
		js.hits.Add(1)
		startOnce.Do(func() { close(fetchStarted) })
		select {
		case <-releaseFetch:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	})

	// Start an uncached unknown-kid refresh that holds refreshMu across the blocked fetch.
	setLastRefresh(v, time.Time{})
	otherDone := make(chan error, 1)
	go func() {
		_, err := v.Validate(t.Context(), good.mint(t, cfg.Issuer, withKid("other")))
		otherDone <- err
	}()
	<-fetchStarted

	// The cached-miss fallback must verify immediately without waiting on releaseFetch.
	cachedDone := make(chan error, 1)
	go func() {
		_, err := v.Validate(t.Context(), cached)
		cachedDone <- err
	}()
	select {
	case err := <-cachedDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("cached-miss fallback blocked behind an in-flight JWKS refresh")
	}
	assert.Equal(t, baseline+1, js.hits.Load(), "cached misses must not trigger a fetch")

	release()
	require.NoError(t, <-otherDone)
}

func TestUnknownKIDFallbackJWKS(t *testing.T) {
	t.Parallel()

	const (
		unknown = "missing"
		goodKID = "fallback-signer"
		encKID  = "encryption-only"
	)
	good := mintRSA(t, goodKID)
	other := mintRSA(t, "other")
	enc := mintRSA(t, encKID)
	require.NoError(t, enc.jwk.Set(jwk.KeyUsageKey, jwk.ForEncryption))
	declared := mintRSA(t, "declared")
	require.NoError(t, declared.jwk.Set(jwk.AlgorithmKey, "RS384"))
	longKID := "missing\r\n\x00" + strings.Repeat("x", 512)
	tests := []struct {
		name, kid   string
		disabled    bool
		algs        []string
		rotated     jwk.Key
		withinFloor bool
		outage      bool
		badSig      bool
		wantReason  Reason
		wantFetch   int32
		wantCached  bool
	}{
		{name: "default off", kid: unknown, disabled: true, wantReason: ReasonUnknownKID, wantFetch: 1, wantCached: true},
		{name: "kid-less"},
		{name: "fallback uses refreshed snapshot", kid: unknown, rotated: good.jwk, wantFetch: 1, wantCached: true},
		{name: "exact hit after refresh", kid: goodKID, rotated: good.jwk, wantFetch: 1},
		{name: "ineligible exact hit after refresh", kid: encKID, rotated: enc.jwk, wantReason: ReasonKeyUnsupported, wantFetch: 1},
		{name: "refresh floor does not cache", kid: unknown, withinFloor: true},
		{name: "outage fails closed", kid: longKID, outage: true, wantReason: ReasonKeysUnavailable, wantFetch: 1},
		{name: "exact hit has wrong signature", kid: "other", wantReason: ReasonSignature},
		{name: "exact hit is encryption key", kid: encKID, wantReason: ReasonKeyUnsupported},
		{name: "exact hit declares different algorithm", kid: "declared", wantReason: ReasonKeyUnsupported},
		{name: "algorithm gate", kid: unknown, algs: []string{testAlgES256}, wantReason: ReasonUnsupportedAlg},
		{name: "fallback signature failure", kid: longKID, badSig: true, wantReason: ReasonSignature, wantFetch: 1, wantCached: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			keys := []jwk.Key{other.jwk, declared.jwk}
			if tt.rotated != enc.jwk {
				keys = append(keys, enc.jwk)
			}
			if tt.rotated == nil {
				keys = append(keys, good.jwk)
			}
			js := newJWKSServer(t, keys...)
			cfg := js.configFor()
			cfg.UnknownKIDFallback = !tt.disabled
			cfg.Algs = tt.algs
			v, err := NewValidator(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)
			js.settle(t)
			baseline := js.hits.Load()

			if tt.rotated != nil {
				// Keep a verifying sibling when the new exact match is ineligible.
				keys := []jwk.Key{good.jwk}
				if tt.rotated != good.jwk {
					keys = append(keys, tt.rotated)
				}
				js.rotate(t, keys...)
			}
			if tt.outage {
				js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
					js.hits.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				})
			}
			token := good.mint(t, js.srv.URL, withKid(tt.kid))
			if tt.badSig {
				token = enc.mint(t, js.srv.URL, withKid(tt.kid))
			}
			if tt.withinFloor {
				setLastRefresh(v, time.Now())
			}
			p, err := v.Validate(t.Context(), token)
			if tt.wantReason == "" {
				require.NoError(t, err)
				assert.Equal(t, testSubject, p.Subject)
			} else {
				code := CodeInvalidToken
				if tt.outage {
					code = CodeUnavailable
				}
				requireAuthnError(t, err, code, tt.wantReason)
				assert.False(t, PossiblyOpaque(err))
				if tt.kid == longKID {
					assert.NotContains(t, err.Error(), longKID)
					assert.NotContains(t, err.Error(), strings.Repeat("x", 128))
					assert.NotContains(t, err.Error(), "\r")
					assert.NotContains(t, err.Error(), "\n")
					assert.NotContains(t, err.Error(), "\x00")
				}
			}
			require.Equal(t, baseline+tt.wantFetch, js.hits.Load())
			require.Equal(t, tt.wantCached, v.knownBadKID(tt.kid))

			switch {
			case tt.wantCached:
				// Disable floor suppression so only the negative cache can prevent a fetch.
				setLastRefresh(v, time.Time{})
				if tt.badSig {
					// A cached exact miss must not cache the signature verdict.
					token = good.mint(t, js.srv.URL, withKid(tt.kid))
				}
				_, err := v.Validate(t.Context(), token)
				if tt.disabled {
					requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
				} else {
					require.NoError(t, err)
				}
				assert.Equal(t, baseline+tt.wantFetch, js.hits.Load())
			case tt.outage:
				setLastRefresh(v, time.Now())
				_, err := v.Validate(t.Context(), token)
				requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
				assert.Equal(t, baseline+tt.wantFetch, js.hits.Load(), "the floor must not hide the failed refresh")
			}
		})
	}
}

func TestUnknownKIDFallbackJWKSCap(t *testing.T) {
	t.Parallel()

	good := mintRSA(t, "good")
	decoy := mintRSA(t, "decoy")
	longKID := "missing\r\n\x00" + strings.Repeat("x", 512)
	tests := []struct {
		name       string
		kid        string // empty defaults to "unmatched"
		enc, sig   int
		wantReason Reason
	}{
		{"empty set", "", 0, 0, ReasonUnknownKID},
		{"all encryption keys", "", 3, 0, ReasonUnknownKID},
		{"mixed set", "", 10, 4, ""},
		{"cap counts eligible keys only", "", 1, 16, ""},
		{"over cap", longKID, 0, 17, ReasonUnknownKID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var keys []jwk.Key
			for i := range tt.enc + tt.sig {
				pub := &decoy.priv.PublicKey
				if tt.sig > 0 && i == tt.enc+tt.sig-1 {
					pub = &good.priv.PublicKey
				}
				key, err := jwk.Import[jwk.Key](pub)
				require.NoError(t, err)
				require.NoError(t, key.Set(jwk.KeyIDKey, fmt.Sprintf("key-%d", i)))
				usage := jwk.ForSignature
				if i < tt.enc {
					usage = jwk.ForEncryption
				}
				require.NoError(t, key.Set(jwk.KeyUsageKey, usage))
				keys = append(keys, key)
			}
			js := newJWKSServer(t, keys...)
			cfg := js.configFor()
			cfg.UnknownKIDFallback = true
			v, err := NewValidator(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)

			kid := tt.kid
			if kid == "" {
				kid = "unmatched"
			}
			p, err := v.Validate(t.Context(), good.mint(t, cfg.Issuer, withKid(kid)))
			if tt.wantReason == "" {
				require.NoError(t, err)
				assert.Equal(t, testSubject, p.Subject)
				return
			}
			requireAuthnError(t, err, CodeInvalidToken, tt.wantReason)
			assert.False(t, PossiblyOpaque(err))
			if tt.sig == 17 {
				assert.Contains(t, err.Error(), "limit of 16 eligible keys")
				assert.NotContains(t, err.Error(), longKID)
				assert.NotContains(t, err.Error(), strings.Repeat("x", 128))
				assert.NotContains(t, err.Error(), "\r")
				assert.NotContains(t, err.Error(), "\n")
				assert.NotContains(t, err.Error(), "\x00")
			}
		})
	}
}

func TestUnknownKIDFallbackJWKSFilters(t *testing.T) {
	t.Parallel()

	good := mintRSA(t, "good")
	goodEC := mintEC(t, "ec")
	goodEd := mintEd(t, "ed")
	wrongCurve := mintECCurve(t, "wrong-curve", elliptic.P384())
	x25519 := okpJWK(t, "x25519", "X25519", 32)
	malformedEC := map[string]any{"kty": "EC", "crv": "P-256", "kid": "bad-ec", "x": "AAAA", "y": "AAAA"}
	weak, _ := mintRawRSA(t, "fallback-weak", 1536, validConfig().Issuer)
	enc := mintRSA(t, "filtered-enc")
	require.NoError(t, enc.jwk.Set(jwk.KeyUsageKey, jwk.ForEncryption))
	signOnly := mintRSA(t, "sign-only")
	require.NoError(t, signOnly.jwk.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign}))
	declared := mintRSA(t, "declared")
	require.NoError(t, declared.jwk.Set(jwk.AlgorithmKey, "RS384"))

	tests := []struct {
		name  string
		bad   any
		good  jwk.Key
		sign  func(*testing.T, string, ...mintOption) string
		cause keyRejection
	}{
		{"use enc", enc.jwk, good.jwk, good.mint, rejectKeyUse},
		{"key_ops without verify", signOnly.jwk, good.jwk, good.mint, rejectKeyOps},
		{"mismatched alg", declared.jwk, good.jwk, good.mint, rejectDeclaredAlg},
		{"wrong EC curve", wrongCurve.jwk, goodEC.jwk, goodEC.mint, rejectCurve},
		{"malformed EC placeholder", malformedEC, goodEC.jwk, goodEC.mint, rejectExport},
		{"X25519 for EdDSA", x25519, goodEd.jwk, goodEd.mint, rejectCurve},
		// jwx retains a placeholder for the weak RSA key that fails export.
		{"weak RSA", rsaJWKJSON(t, "weak", &weak.PublicKey), good.jwk, good.mint, rejectExport},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			js := newJWKSServer(t)
			serve := func(keys ...any) {
				t.Helper()
				doc, err := json.Marshal(map[string]any{"keys": keys})
				require.NoError(t, err)
				js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(doc)
				})
			}
			serve(tt.bad)
			cfg := js.configFor()
			cfg.UnknownKIDFallback = true
			v, err := NewValidator(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)

			_, err = v.Validate(t.Context(), tt.sign(t, cfg.Issuer, withKid("missing")))
			requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
			assert.Contains(t, err.Error(), tt.cause.String())
			assert.False(t, PossiblyOpaque(err))

			serve(tt.bad, tt.good)
			setLastRefresh(v, time.Time{})
			p, err := v.Validate(t.Context(), tt.sign(t, cfg.Issuer, withKid("another-miss")))
			require.NoError(t, err, "an ineligible key must not disqualify its sibling")
			assert.Equal(t, testSubject, p.Subject)
		})
	}
}

// TestConcurrentUnknownKidSingleRefresh proves the mutex+floor serializes
// concurrent unknown-kid recoveries into exactly one refresh fetch.
func TestConcurrentUnknownKidSingleRefresh(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// Settle construction's fetches before the baseline; see settle's doc
	// comment for why construction can cause more than one fetch.
	js.settle(t)
	baseline := js.hits.Load()
	stranger := mintRSA(t, "stranger")
	token := stranger.mint(t, js.srv.URL)

	const callers = 16
	var wg sync.WaitGroup
	wg.Add(callers)
	for range callers {
		go func() {
			defer wg.Done()
			_, err := v.Validate(context.Background(), token)
			// All callers get unknown_kid (the key never appears).
			assert.Error(t, err)
		}()
	}
	wg.Wait()

	// The mutex+floor collapses the concurrent refresh attempts to exactly one
	// fetch. httprc's Controller.Refresh is synchronous, so lastRefresh is
	// stamped only after the fetch completes; any caller that then acquires
	// refreshMu sees a fresh timestamp and skips the network. No race window.
	assert.Equal(t, int32(1), js.hits.Load()-baseline,
		"concurrent unknown-kid recoveries must be collapsed to exactly one refresh fetch")
}

func TestConcurrentUnknownKIDFallbackSingleRefresh(t *testing.T) {
	t.Parallel()

	for _, outage := range []bool{false, true} {
		name := "success"
		if outage {
			name = "outage fails closed"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			good := mintRSA(t, "good")
			js := newJWKSServer(t, good.jwk)
			cfg := js.configFor()
			cfg.UnknownKIDFallback = true
			v, err := NewValidator(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)
			js.settle(t)
			baseline := js.hits.Load()

			if outage {
				js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
					js.hits.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				})
			}
			token := good.mint(t, js.srv.URL, withKid("unmatched"))

			const callers = 16
			errs := make([]error, callers)
			var wg sync.WaitGroup
			wg.Add(callers)
			for i := range callers {
				go func() {
					defer wg.Done()
					_, errs[i] = v.Validate(t.Context(), token)
				}()
			}
			wg.Wait()

			for _, err := range errs {
				if outage {
					requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
				} else {
					require.NoError(t, err)
				}
			}
			assert.Equal(t, int32(1), js.hits.Load()-baseline)
		})
	}
}

// TestUnknownKidNotNegativeCachedWithinFloor covers FIX 4: when an unknown kid
// is presented within refreshFloor (so refreshOnce skips the fetch and reports
// refreshed=false), the kid must NOT be negative-cached. A rotation that
// published a new kid just after the last refresh would otherwise be
// blackholed for negativeCacheTTL even though no fetch actually inspected the
// new JWKS. After the floor elapses, a subsequent Validate must refresh and
// succeed.
func TestUnknownKidNotNegativeCachedWithinFloor(t *testing.T) {
	t.Parallel()
	// This test sleeps past refreshFloor; it is safe in parallel because it
	// uses its own validator/JWKS server instance and the timing is relative
	// to that validator's own lastRefresh.
	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// First unknown-kid recovery: stamp lastRefresh with a real fetch, so the
	// next recovery is inside refreshFloor.
	stranger := mintRSA(t, "stranger")
	strangerToken := stranger.mint(t, js.srv.URL)
	_, err = v.Validate(context.Background(), strangerToken)
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)

	// Rotate the JWKS to publish a brand-new key under a new kid.
	newKey := mintRSA(t, "rotated")
	js.rotate(t, newKey.jwk)
	newToken := newKey.mint(t, js.srv.URL)

	// Pin lastRefresh to NOW so the next recovery is unambiguously inside
	// refreshFloor. Setting it directly rather than relying on the wall clock is
	// deliberate: under load the first recovery above can be more than
	// refreshFloor in the past by the time we get here, which would let the
	// fetch through and make this test assert the opposite of its intent.
	setLastRefresh(v, time.Now())

	// Within the floor: refreshOnce skips the fetch (refreshed=false), the
	// new kid is not in the stale cached set, so Validate rejects with
	// unknown_kid — but must NOT negative-cache the kid.
	_, err = v.Validate(context.Background(), newToken)
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
	assert.False(t, v.knownBadKID("rotated"),
		"a kid must not be negative-cached when no fetch actually happened")

	// Past the floor: refreshOnce now fetches, sees the rotated key, and
	// Validate succeeds. This is the regression the refreshed-flag gating
	// prevents — under the old behavior the kid was blackholed for 30s and this
	// failed. Backdating lastRefresh is equivalent to sleeping past the floor,
	// without the sleep or the timing assumption.
	setLastRefresh(v, time.Now().Add(-2*refreshFloor))
	p, err := v.Validate(context.Background(), newToken)
	require.NoError(t, err, "after the floor, a rotated kid must refresh and validate")
	assert.Equal(t, testSubject, p.Subject)
}

// setLastRefresh overwrites the validator's unknown-kid refresh floor timestamp
// under its mutex, so a test can place itself inside or outside refreshFloor
// deterministically instead of racing the wall clock.
func setLastRefresh(v *Validator, at time.Time) {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	v.lastRefresh = at
}

// --- ParseBearer -----------------------------------------------------------

func TestParseBearer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		// wantToken is the expected token on success.
		wantToken string
		// wantReason, when non-empty, asserts the failure reason.
		wantReason Reason
	}{
		{name: "empty value", in: "", wantReason: ReasonMissingHeader},
		{name: "bearer exact", in: "Bearer abc.def.ghi", wantToken: testToken},
		{name: "bearer lowercase", in: "bearer abc.def.ghi", wantToken: testToken},
		{name: "bearer uppercase", in: "BEARER abc.def.ghi", wantToken: testToken},
		{name: "bearer mixed case", in: "BeArEr abc.def.ghi", wantToken: testToken},
		{name: "no scheme", in: testToken, wantReason: ReasonMalformed},
		{name: "scheme only", in: "Bearer", wantReason: ReasonMalformed},
		{name: "scheme trailing space no token", in: "Bearer ", wantReason: ReasonMalformed},
		{name: "empty token part", in: "Bearer  ", wantReason: ReasonMalformed},
		{name: "extra whitespace segment", in: "Bearer abc def", wantReason: ReasonMalformed},
		{name: "tab separator", in: "Bearer\tabc.def.ghi", wantReason: ReasonMalformed},
		{name: "leading whitespace", in: " Bearer abc.def.ghi", wantReason: ReasonMalformed},
		{name: "wrong scheme", in: "Basic abc.def.ghi", wantReason: ReasonUnsupportedScheme},
		{name: "wrong scheme lowercase", in: "basic abc", wantReason: ReasonUnsupportedScheme},
		{name: "negotiate scheme", in: "Negotiate x", wantReason: ReasonUnsupportedScheme},
		{name: "digest scheme", in: "Digest abc.def.ghi", wantReason: ReasonUnsupportedScheme},
		{
			name:       "token at max length",
			in:         "Bearer " + strings.Repeat("a", maxTokenLength),
			wantToken:  strings.Repeat("a", maxTokenLength),
			wantReason: "",
		},
		{
			name:       "token over max length",
			in:         "Bearer " + strings.Repeat("a", maxTokenLength+1),
			wantReason: ReasonMalformed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseBearer(tt.in)
			if tt.wantReason != "" {
				requireAuthnError(t, err, CodeInvalidRequest, tt.wantReason)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantToken, got)
		})
	}
}

// --- malformed / non-JWT (load-bearing §8) ---------------------------------

// TestMalformedTokens pin the CodeInvalidToken+ReasonMalformed contract that
// ToolHive's introspection fallback depends on: a non-JWT, a 2-segment and a
// 4-segment token must all be malformed, never a signature or other error.
func TestMalformedTokens(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	tests := []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "opaque string", token: "not-a-jwt"},
		{name: "2 segments", token: "abc.def"},
		{name: "4 segments", token: "abc.def.ghi.jkl"},
		{name: "bad base64 header", token: "!!!.def.ghi"},
		{name: "bad base64 payload", token: "abc.!!!.ghi"},
		{name: "non-JSON header", token: "Z29vZA.Z29vZA.Z29vZA"}, // "good"."good"."good"
		{name: "token over max length", token: strings.Repeat("a", maxTokenLength+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := v.Validate(context.Background(), tt.token)
			// PIN: CodeInvalidToken + ReasonMalformed (§8).
			requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
			assert.True(t, PossiblyOpaque(err), "not a JWT, so possibly opaque")
		})
	}
}

func TestStrictHeader(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	kid, _ := rsaKey.jwk.KeyID()
	payload, err := json.Marshal(defaultClaims(js.srv.URL))
	require.NoError(t, err)

	hdr := func(format string, args ...any) []byte { return fmt.Appendf(nil, format, args...) }
	tests := []struct {
		name       string
		header     []byte
		wantOK     bool
		wantReason Reason
		wantOpaque bool
	}{
		{name: "kid twice", header: hdr(`{"alg":"RS256","kid":%q,"kid":%q}`, kid, kid), wantReason: ReasonMalformed},
		{name: "alg twice, same value", header: hdr(`{"alg":"RS256","alg":"RS256","kid":%q}`, kid), wantReason: ReasonMalformed},
		{name: "alg twice, none then RS256", header: hdr(`{"alg":"none","alg":"RS256","kid":%q}`, kid), wantReason: ReasonMalformed},
		{name: "invalid UTF-8 in a string member", header: hdr("{\"alg\":\"RS256\",\"kid\":%q,\"typ\":\"\xff\"}", kid), wantReason: ReasonMalformed},
		{name: "member Alg is an unknown member", header: hdr(`{"alg":"RS256","Alg":"none","kid":%q}`, kid), wantOK: true},
		{name: "trailing data after the object", header: hdr(`{"alg":"RS256","kid":%q}x`, kid), wantReason: ReasonMalformed, wantOpaque: true},
		// Only "Alg" is present, so the exact-name alg gate sees no alg.
		{name: "capitalised Alg only", header: hdr(`{"Alg":"RS256","kid":%q}`, kid), wantReason: ReasonUnsupportedAlg},
		{name: "lone surrogate escape in a string member", header: []byte(`{"alg":"RS256","kid":"` + kid + `","typ":"\ud800"}`), wantReason: ReasonMalformed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			token := signRaw(t, jwt.SigningMethodRS256, rsaKey.priv, tt.header, payload)
			p, err := v.Validate(context.Background(), token)
			if tt.wantOK {
				require.NoError(t, err)
				assert.Equal(t, testSubject, p.Subject)
				return
			}
			requireAuthnError(t, err, CodeInvalidToken, tt.wantReason)
			assert.Equal(t, tt.wantOpaque, PossiblyOpaque(err))
		})
	}
}

// TestNonCanonicalHeaderBase64 pins that the header is decoded with the same
// strict base64url as the verified parser, before the alg gate. The header
// {"typ":"JWT"} is 13 bytes, so its raw base64url form is 18 characters
// (length mod 4 == 2). Flipping the low bit of the last character sets one of
// its four padding bits, which lax decoding ignores but strict decoding
// refuses. The header has no alg, so the only way to get ReasonMalformed here
// is the strict base64 check.
func TestNonCanonicalHeaderBase64(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	header := []byte(`{"typ":"JWT"}`)
	canonical := base64.RawURLEncoding.EncodeToString(header)
	require.Equal(t, 2, len(canonical)%4, "header must encode to length mod 4 == 2")

	last := strings.IndexByte(alphabet, canonical[len(canonical)-1])
	require.GreaterOrEqual(t, last, 0)
	altered := canonical[:len(canonical)-1] + string(alphabet[last^1])
	require.NotEqual(t, canonical, altered)

	// The test is only meaningful if strict rejects the altered segment and
	// lax decodes it to the same bytes as the canonical header.
	_, err = base64.RawURLEncoding.Strict().DecodeString(altered)
	require.Error(t, err, "strict decoding must reject non-zero padding bits")
	lax, err := base64.RawURLEncoding.DecodeString(altered)
	require.NoError(t, err)
	require.Equal(t, header, lax)

	kid, _ := rsaKey.jwk.KeyID()
	payload, err := json.Marshal(defaultClaims(js.srv.URL))
	require.NoError(t, err)
	signed := signRaw(t, jwt.SigningMethodRS256, rsaKey.priv, fmt.Appendf(nil, `{"alg":%q,"kid":%q}`, testAlgRS256, kid), payload)
	_, payloadAndSig, _ := strings.Cut(signed, ".")
	token := altered + "." + payloadAndSig

	_, err = v.Validate(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
	assert.True(t, PossiblyOpaque(err), "a header that fails strict base64 is not JWT-shaped")
}

func TestStrictPayload(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	kid, _ := rsaKey.jwk.KeyID()
	header := fmt.Appendf(nil, `{"alg":%q,"kid":%q,"typ":"JWT"}`, testAlgRS256, kid)

	// basePayload is the default claims as JSON, without its closing brace, so
	// a row can splice extra members on the end. Each row's extra member is
	// appended after the real claims.
	basePayload, err := json.Marshal(defaultClaims(js.srv.URL))
	require.NoError(t, err)
	withMembers := func(extra string) []byte {
		return []byte(string(basePayload[:len(basePayload)-1]) + "," + extra + "}")
	}

	tests := []struct {
		name       string
		header     []byte
		payload    []byte
		method     jwt.SigningMethod
		key        any
		wantOK     bool
		wantReason Reason
		wantOpaque bool
	}{
		{
			name:       "sub twice",
			header:     header,
			payload:    withMembers(`"sub":"bob"`),
			wantReason: ReasonMalformed,
		},
		{
			name:       "act.sub twice",
			header:     header,
			payload:    withMembers(`"act":{"sub":"a","sub":"b"}`),
			wantReason: ReasonMalformed,
		},
		{
			name:       "invalid UTF-8 in a string claim",
			header:     header,
			payload:    withMembers("\"name\":\"\xff\""),
			wantReason: ReasonMalformed,
		},
		{
			name:       "lone surrogate escape in a string claim",
			header:     header,
			payload:    withMembers(`"name":"\ud800"`),
			wantReason: ReasonMalformed,
		},
		{
			name:       "trailing data after the payload object",
			header:     header,
			payload:    []byte(string(basePayload) + " x"),
			wantReason: ReasonMalformed,
			wantOpaque: true,
		},
		{
			// The alg gate runs first, so the repeated sub is never examined.
			name:       "disallowed alg with a repeated sub",
			header:     []byte(`{"alg":"HS256","typ":"JWT"}`),
			payload:    withMembers(`"sub":"bob"`),
			method:     jwt.SigningMethodHS256,
			key:        []byte("unused-test-secret"),
			wantReason: ReasonUnsupportedAlg,
		},
		{
			name:    "valid nested act without repeats",
			header:  header,
			payload: withMembers(`"act":{"sub":"agent-1"}`),
			wantOK:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			method, key := jwt.SigningMethod(jwt.SigningMethodRS256), any(rsaKey.priv)
			if tt.method != nil {
				method, key = tt.method, tt.key
			}
			token := signRaw(t, method, key, tt.header, tt.payload)
			p, err := v.Validate(context.Background(), token)
			if tt.wantOK {
				require.NoError(t, err)
				assert.Equal(t, testSubject, p.Subject)
				return
			}
			requireAuthnError(t, err, CodeInvalidToken, tt.wantReason)
			assert.Equal(t, tt.wantOpaque, PossiblyOpaque(err))
		})
	}
}

func TestSignRawRoundTrip(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	kid, _ := rsaKey.jwk.KeyID()

	// Field order gives the canonical member order: alg, kid, typ.
	type jwsHeader struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ,omitempty"`
	}

	tests := []struct {
		name   string
		header jwsHeader
	}{
		{name: "alg and kid", header: jwsHeader{Alg: testAlgRS256, Kid: kid}},
		{name: "alg, kid and typ", header: jwsHeader{Alg: testAlgRS256, Kid: kid, Typ: "JWT"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			header, err := json.Marshal(tt.header)
			require.NoError(t, err)

			claims := defaultClaims(js.srv.URL)
			claims["act"] = map[string]any{claimSub: "agent-1"}
			payload, err := json.Marshal(claims)
			require.NoError(t, err)

			token := signRaw(t, jwt.SigningMethodRS256, rsaKey.priv, header, payload)
			p, err := v.Validate(context.Background(), token)
			require.NoError(t, err)
			assert.Equal(t, testSubject, p.Subject)
		})
	}
}

// --- leeway ----------------------------------------------------------------

func TestLeeway(t *testing.T) {
	t.Parallel()

	// A fixed small leeway makes just-inside/just-outside assertions precise.
	const leeway = 30 * time.Second

	setup := func(t *testing.T) (rsaPair, *jwksServer, *Validator) {
		t.Helper()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		cfg := js.configFor()
		cfg.Leeway = leeway
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)
		return rsaKey, js, v
	}

	t.Run("exp just inside leeway accepted", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimExp, time.Now().Add(-(leeway/2)).Unix()),
			withClaim(claimIat, time.Now().Add(-time.Hour).Unix()))
		_, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "exp within leeway must be accepted")
	})

	t.Run("exp just outside leeway rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimExp, time.Now().Add(-(leeway*2)).Unix()),
			withClaim(claimIat, time.Now().Add(-3*time.Hour).Unix()))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
	})

	t.Run("nbf just inside leeway accepted", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim("nbf", time.Now().Add(leeway/2).Unix()))
		_, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "nbf within leeway must be accepted")
	})

	t.Run("nbf just outside leeway rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim("nbf", time.Now().Add(leeway*2).Unix()))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonNotYetValid)
	})

	t.Run("iat just inside leeway accepted", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimIat, time.Now().Add(leeway/2).Unix()))
		_, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "iat within leeway must be accepted")
	})

	t.Run("iat just outside leeway rejected", func(t *testing.T) {
		t.Parallel()
		rsaKey, js, v := setup(t)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimIat, time.Now().Add(leeway*2).Unix()))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonIssuedInFuture)
	})

	// TestDisableLeeway pins the whole point of the field: the SAME
	// one-second-expired token is accepted under the 60s default and rejected
	// once DisableLeeway opts out of it.
	t.Run("DisableLeeway rejects a token the default leeway would accept", func(t *testing.T) {
		t.Parallel()
		rsaKey := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, rsaKey.jwk)
		token := rsaKey.mint(t, js.srv.URL,
			withClaim(claimExp, time.Now().Add(-time.Second).Unix()))

		defaultCfg := js.configFor()
		vDefault, err := NewValidator(context.Background(), defaultCfg)
		require.NoError(t, err)
		t.Cleanup(vDefault.Close)
		_, err = vDefault.Validate(context.Background(), token)
		require.NoError(t, err, "a 1s-expired token must be accepted inside the 60s default leeway")

		noLeewayCfg := js.configFor()
		noLeewayCfg.DisableLeeway = true
		vNoLeeway, err := NewValidator(context.Background(), noLeewayCfg)
		require.NoError(t, err)
		t.Cleanup(vNoLeeway.Close)
		_, err = vNoLeeway.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
	})
}

// --- Principal hygiene ------------------------------------------------------

// TestPrincipalNeverContainsRawToken proves the serialized token never
// appears in the Principal, both on the struct and on its JSON marshaling.
func TestPrincipalNeverContainsRawToken(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	token := rsaKey.mint(t, js.srv.URL)
	p, err := v.Validate(context.Background(), token)
	require.NoError(t, err)

	segments := strings.Split(token, ".")
	require.Len(t, segments, 3)
	decodedPayload, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)
	decodedHeader, err := base64.RawURLEncoding.DecodeString(segments[0])
	require.NoError(t, err)
	require.NotNil(t, p.payload)
	assert.Equal(t, decodedPayload, *p.payload.data)
	assert.NotContains(t, string(*p.payload.data), token)
	assert.NotContains(t, string(*p.payload.data), segments[0])
	assert.NotContains(t, string(*p.payload.data), string(decodedHeader))
	assert.NotContains(t, string(*p.payload.data), segments[2])

	// The struct fields never carry the token.
	assert.NotContains(t, p.Issuer, token)
	assert.NotContains(t, p.Subject, token)
	assert.NotContains(t, p.Name, token)

	// Nor does the JSON marshaling of the whole Principal.
	data, err := json.Marshal(p)
	require.NoError(t, err)
	assert.NotContains(t, string(data), token,
		"the serialized token must never appear in the Principal's JSON form")
}

// TestErrorDetailIsLogOnly confirms the log-vs-wire split: for a failure
// carrying detail, Error() differs from the bare Reason (detail is present in
// the log string but not in the client-safe Reason).
func TestErrorDetailIsLogOnly(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	stranger := mintRSA(t, "stranger")
	_, err = v.Validate(context.Background(), stranger.mint(t, js.srv.URL))
	require.Error(t, err)
	var authnErr *Error
	require.ErrorAs(t, err, &authnErr)
	assert.NotEqual(t, string(authnErr.Reason), authnErr.Error(),
		"Error() must carry detail beyond the bare Reason")
	assert.Contains(t, authnErr.Error(), string(authnErr.Reason),
		"Error() should still embed the Reason")
}

// --- concurrency -------------------------------------------------------------

// TestValidateConcurrent exercises Validate under -race: many goroutines
// validating a mix of valid and invalid tokens concurrently must not race or
// panic.
func TestValidateConcurrent(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	ecKey := mintEC(t, "ec-1")
	js := newJWKSServer(t, rsaKey.jwk, ecKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	goodRSA := rsaKey.mint(t, js.srv.URL)
	goodEC := ecKey.mint(t, js.srv.URL)
	stranger := mintRSA(t, "stranger")
	badKID := stranger.mint(t, js.srv.URL)

	tokens := []string{goodRSA, goodEC, badKID, "not-a-jwt"}

	// Each worker writes only its own results slot; outcomes are asserted in
	// the main goroutine below so every concurrent Validate pins its expected
	// result, not just the absence of a data race.
	type outcome struct {
		p   Principal
		err error
	}
	const workers = 32
	results := make([]outcome, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func() {
			defer wg.Done()
			p, err := v.Validate(context.Background(), tokens[i%len(tokens)])
			results[i] = outcome{p: p, err: err}
		}()
	}
	wg.Wait()

	for i, r := range results {
		switch i % len(tokens) {
		case 0, 1: // goodRSA, goodEC
			require.NoError(t, r.err)
			assert.Equal(t, testSubject, r.p.Subject)
		case 2: // badKID: unknown kid, recovered by one refresh then rejected
			requireAuthnError(t, r.err, CodeInvalidToken, ReasonUnknownKID)
		case 3: // "not-a-jwt"
			requireAuthnError(t, r.err, CodeInvalidToken, ReasonMalformed)
		}
	}
}

// --- key eligibility filters -------------------------------------------------

// TestKeyOpsFilter covers the RFC 7517 §4.3 key_ops filter: a key whose
// key_ops lacks "verify" is not selected; one with "verify" is.
func TestKeyOpsFilter(t *testing.T) {
	t.Parallel()

	// Key with key_ops=["sign"] only: not eligible for verification.
	signOnly := mintRSA(t, "sign-only")
	require.NoError(t, signOnly.jwk.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign}))
	// Key with key_ops=["verify"]: eligible.
	verifyKey := mintRSA(t, "verify")
	require.NoError(t, verifyKey.jwk.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpVerify}))

	js := newJWKSServer(t, signOnly.jwk, verifyKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// The verify key works.
	token := verifyKey.mint(t, js.srv.URL)
	_, err = v.Validate(context.Background(), token)
	require.NoError(t, err, "key_ops containing verify must be eligible")

	// The sign-only key does not. The key is present under that kid, so the
	// failure names the key_ops problem rather than pointing at the kid.
	token2 := signOnly.mint(t, js.srv.URL)
	_, err = v.Validate(context.Background(), token2)
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	assert.Contains(t, err.Error(), "key_ops")
}

// TestKeyAlgFilter covers RFC 8725 §3.9: a JWK that declares alg must match
// the token's alg; one that omits alg falls through to the kty backstop.
func TestKeyAlgFilter(t *testing.T) {
	t.Parallel()

	// Key declares alg "RS384"; a token signed RS256 must not select it.
	declared := mintRSA(t, "declared")
	require.NoError(t, declared.jwk.Set(jwk.AlgorithmKey, "RS384"))
	js := newJWKSServer(t, declared.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// RS256 token against a key declaring RS384 → alg mismatch → filtered, and
	// reported as key_unsupported naming the declared-alg disagreement.
	token := declared.mint(t, js.srv.URL, withMethod(jwt.SigningMethodRS256, declared.priv))
	_, err = v.Validate(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	assert.Contains(t, err.Error(), "alg")
}

// TestKeyExportEdgeCases unit-tests the internal key helpers directly. The
// alg gate in Validate admits only allow-listed algs, so the off-allowlist default
// branches below are unreachable through Validate; this test keeps them honest
// as defense-in-depth and covers cross-type export failures.
func TestKeyExportEdgeCases(t *testing.T) {
	t.Parallel()

	ecKey := mintEC(t, "ec-1")
	rsaKey := mintRSA(t, "rsa-1")

	// Off-allowlist algs hit the default (defensive) branches.
	assert.Equal(t, rejectKeyType, keyTypeMatchesAlg(ecKey.jwk, "HS256"))
	assert.False(t, curveMatchesAlg("P-256", "HS256"))
	_, err := exportKey(rsaKey.jwk, "HS256")
	assert.Error(t, err, "off-allowlist alg must fail export")

	// Cross-type exports must fail: an RSA JWK is not an EC key and vice
	// versa (this is why the kty/curve backstop filters before export).
	_, err = exportKey(rsaKey.jwk, "ES256")
	assert.Error(t, err, "an RSA JWK must not export as an EC key")
	_, err = exportKey(ecKey.jwk, "RS256")
	assert.Error(t, err, "an EC JWK must not export as an RSA key")
}

// TestNegativeCacheEviction proves the negative cache is bounded in entry
// count: filling it past its bound evicts the oldest entry rather than
// growing unboundedly.
func TestNegativeCacheEviction(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// Record negativeCacheMaxEntries + a few distinct kids directly (bypassing
	// Validate) to test the bound without 130 network refreshes.
	for i := range negativeCacheMaxEntries + 4 {
		v.recordBadKID(fmt.Sprintf("kid-%d", i))
	}
	v.negativeMu.Lock()
	got := len(v.negativeKids)
	v.negativeMu.Unlock()
	assert.LessOrEqual(t, got, negativeCacheMaxEntries,
		"negative cache must be bounded in entry count")
}

// TestErrorUnwrapTraversesDetail pins the wrapping contract that
// mapParseError's errors.As-first ordering relies on: errors.Is must traverse
// through the *Error to the wrapped golang-jwt sentinel detail, and errors.As
// must extract the *Error itself.
func TestErrorUnwrapTraversesDetail(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	token := rsaKey.mint(t, js.srv.URL,
		withClaim(claimExp, time.Now().Add(-2*time.Hour).Unix()),
		withClaim(claimIat, time.Now().Add(-3*time.Hour).Unix()))
	_, err = v.Validate(context.Background(), token)
	require.Error(t, err)

	// Unwrap: errors.Is reaches the wrapped golang-jwt sentinel.
	assert.ErrorIs(t, err, jwt.ErrTokenExpired,
		"errors.Is must traverse through *Error to the wrapped detail")

	// errors.As extracts the *Error itself.
	var authnErr *Error
	require.ErrorAs(t, err, &authnErr)
	assert.Equal(t, ReasonExpired, authnErr.Reason)
}

// TestKeysUnavailable distinguishes "key material source unreachable" from
// "kid not found": a validator whose JWKS becomes unreachable and has no
// cached key for the kid reports CodeUnavailable/ReasonKeysUnavailable.
func TestKeysUnavailable(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// Close the server so the JWKS endpoint is unreachable, then force a
	// refresh that fails: a token with an unknown kid now hits the
	// keys-unavailable path rather than unknown_kid.
	js.srv.Close()
	stranger := mintRSA(t, "stranger")
	_, err = v.Validate(context.Background(), stranger.mint(t, js.srv.URL))
	requireAuthnError(t, err, CodeUnavailable, ReasonKeysUnavailable)
}

// TestRefreshOnceUsesLifetimeContext covers FIX 3: the unknown-kid recovery
// refresh must run on a context derived from the validator's lifetime context
// (v.ctx), NOT the per-request context. A client that disconnects mid-refresh
// (canceling the request ctx) must not cancel the shared JWKS fetch. We
// trigger a recovery, cancel the request ctx once the JWKS GET is in flight,
// and assert the fetch still completes (the JWKS server records the hit) —
// which would fail if refreshOnce bound the fetch to the request ctx.
func TestRefreshOnceUsesLifetimeContext(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// Force the next recovery to actually fetch by backdating the refresh floor
	// past refreshFloor. Backdating rather than sleeping keeps this deterministic
	// under load and shaves a second off the run.
	setLastRefresh(v, time.Now().Add(-2*refreshFloor))
	js.settle(t)
	baseline := js.hits.Load()

	// started fires when the JWKS GET arrives; the handler then blocks until
	// the test signals it may answer, giving us a window to cancel reqCtx
	// while the fetch is in flight.
	started := make(chan struct{})
	release := make(chan struct{})
	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
		js.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		data, err := json.Marshal(*js.set.Load())
		if err != nil {
			t.Errorf("marshal jwks: %v", err)
			return
		}
		_, _ = w.Write(data)
	})
	t.Cleanup(func() { js.setOverride(nil) })

	// A new unknown kid triggers the recovery refresh inside the keyfunc.
	stranger := mintRSA(t, "stranger")
	token := stranger.mint(t, js.srv.URL)

	reqCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	validateDone := make(chan struct{})
	go func() {
		defer close(validateDone)
		_, _ = v.Validate(reqCtx, token)
	}()

	// Wait for the JWKS GET to arrive, then cancel the request ctx while the
	// fetch is still in flight.
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("the recovery refresh did not hit the JWKS server in time")
	}
	cancel()

	// Release the handler so the fetch can answer. If refreshOnce used reqCtx,
	// the canceled context would abort the in-flight GET before this point and
	// the handler would never reach the hit counter (the transport returns a
	// context-canceled error and the request completes without the handler
	// finishing). Using v.ctx the GET completes and the hit is recorded.
	close(release)

	<-validateDone

	assert.Equal(t, int32(1), js.hits.Load()-baseline,
		"the recovery refresh must complete on v.ctx even when the request ctx is canceled mid-fetch")
}

// --- ToolHive compatibility relaxations (Phase B) --------------------------

// TestIssuerlessValidation covers B1: a JWKSURL-only config (no Issuer) must
// construct and must validate tokens WITHOUT verifying iss, matching ToolHive,
// which skips the issuer check when its Issuer is unset (pkg/auth/token.go
// `if v.issuer != ""`). Principal.Issuer must still report the token's actual
// iss claim, since Config no longer carries it.
func TestIssuerlessValidation(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	cfg := js.configFor()
	cfg.Issuer = "" // JWKSURL-only: the JWKS endpoint is the trust boundary
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err, "a JWKSURL-only config must construct")
	t.Cleanup(v.Close)

	t.Run("any issuer accepted", func(t *testing.T) {
		t.Parallel()
		token := rsaKey.mint(t, "https://some-other-issuer.example.com")
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "iss must not be verified when Issuer is empty")
		assert.Equal(t, "https://some-other-issuer.example.com", p.Issuer,
			"Principal.Issuer must come from the verified claim, not Config")
	})

	t.Run("absent issuer accepted", func(t *testing.T) {
		t.Parallel()
		token := rsaKey.mint(t, js.srv.URL, withoutClaim(claimIss))
		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err, "a missing iss must be accepted when Issuer is empty")
		assert.Empty(t, p.Issuer)
	})
}

// TestIssuerStillVerifiedWhenConfigured is the other half of B1: relaxing the
// requirement must not weaken the configured case.
func TestIssuerStillVerifiedWhenConfigured(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	token := rsaKey.mint(t, "https://attacker.example.com")
	_, err = v.Validate(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonIssuer)
}

// TestAllowAnyAudience covers B2: AllowAnyAudience disables audience
// verification, matching ToolHive's behavior when its Audience is unset.
func TestAllowAnyAudience(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	cfg := js.configFor()
	cfg.Audiences = nil
	cfg.AllowAnyAudience = true
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	for _, tt := range []struct {
		name string
		opt  mintOption
	}{
		{name: "unrelated audience accepted", opt: withClaim(claimAud, "https://someone-elses-api.example.com")},
		{name: "bare-identifier audience accepted", opt: withClaim(claimAud, "some-client-id")},
		{name: "absent audience accepted", opt: withoutClaim(claimAud)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := v.Validate(context.Background(), rsaKey.mint(t, js.srv.URL, tt.opt))
			require.NoError(t, err, "audience must not be verified under AllowAnyAudience")
		})
	}
}

// TestNonURIAudienceMatching covers the other half of B2: non-URI audiences are
// not merely accepted by config validation, they must actually MATCH a token's
// aud claim, and a mismatch must still be rejected.
func TestNonURIAudienceMatching(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	cfg := js.configFor()
	cfg.Audiences = []string{"550e8400-e29b-41d4-a716-446655440000", "my-client-id"}
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	t.Run("GUID audience matches", func(t *testing.T) {
		t.Parallel()
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimAud, "550e8400-e29b-41d4-a716-446655440000"))
		_, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
	})

	t.Run("second entry matches (any-of)", func(t *testing.T) {
		t.Parallel()
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimAud, "my-client-id"))
		_, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
	})

	t.Run("mismatch still rejected", func(t *testing.T) {
		t.Parallel()
		token := rsaKey.mint(t, js.srv.URL, withClaim(claimAud, "not-my-client-id"))
		_, err := v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonAudience)
	})
}

// TestMaxTokenLifetimeDisabledByDefault covers B3: a zero MaxTokenLifetime
// imposes no exp-iat bound, so a long-lived token that ToolHive accepts today
// (it has no lifetime check at all) is not rejected merely by adopting authn.
func TestMaxTokenLifetimeDisabledByDefault(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	cfg := js.configFor()
	require.Zero(t, cfg.MaxTokenLifetime, "the test fixture must not set a lifetime bound")
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// A 30-day span: comfortably beyond the 24h cap that used to be defaulted.
	iat := time.Now().Add(-time.Hour)
	token := rsaKey.mint(t, js.srv.URL,
		withClaim(claimIat, iat.Unix()),
		withClaim(claimExp, iat.Add(30*24*time.Hour).Unix()))
	_, err = v.Validate(context.Background(), token)
	require.NoError(t, err, "a zero MaxTokenLifetime must impose no exp-iat bound")
}

// --- log-safety, shutdown, and iat:0 (review follow-ups) -------------------

// TestParseBearerNeverLeaksCredential covers the credential-disclosure finding:
// Error() is documented as log-safe, and a malformed header routinely still
// carries a live token ("Bearer <token> junk", or a token sent with no scheme).
// No error from ParseBearer may contain any byte of the header value.
func TestParseBearerNeverLeaksCredential(t *testing.T) {
	t.Parallel()

	const secret = "s3cr3t-live-token-do-not-log"
	for _, tt := range []struct {
		name   string
		header string
	}{
		{name: "trailing junk after a valid token", header: "Bearer " + secret + " junk"},
		{name: "token with no scheme", header: secret},
		{name: "tab separator", header: "Bearer\t" + secret},
		{name: "wrong scheme", header: "Basic " + secret},
		{name: "internal whitespace", header: "Bearer " + secret + " " + secret},
		{name: "over-long token", header: "Bearer " + strings.Repeat("x", maxTokenLength+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseBearer(tt.header)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), secret,
				"the error text must not carry the credential: Error() is logged")
			// Stronger: no substring of the header at all beyond the scheme name.
			assert.NotContains(t, err.Error(), tt.header,
				"the error text must not echo the header value")
		})
	}
}

// TestParseBearerRejectsControlCharacters covers the header-injection finding:
// a token carrying CR/LF or other non-printable-ASCII bytes must be rejected
// rather than returned verbatim, since a consumer may place it in an outbound
// HTTP header (e.g. an introspection request). ParseBearer deliberately does
// NOT enforce the strict RFC 7235 token68 alphabet (see validate.go), so
// realistic opaque tokens using characters outside that alphabet must still
// parse.
func TestParseBearerRejectsControlCharacters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{name: "CRLF", in: "Bearer abc\r\ndef", wantErr: true},
		{name: "LF", in: "Bearer abc\ndef", wantErr: true},
		{name: "CR", in: "Bearer abc\rdef", wantErr: true},
		{name: "NUL", in: "Bearer abc\x00def", wantErr: true},
		{name: "ESC", in: "Bearer abc\x1bdef", wantErr: true},
		{name: "DEL", in: "Bearer abc\x7fdef", wantErr: true},
		{name: "base64url opaque token", in: "Bearer abcDEF123-_xyz"},
		{name: "gho_-prefixed opaque token", in: "Bearer gho_16C7e42F292c6912E7710c838347Ae178B4a"},
		{name: "UUID opaque token", in: "Bearer 550e8400-e29b-41d4-a716-446655440000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseBearer(tt.in)
			if tt.wantErr {
				requireAuthnError(t, err, CodeInvalidRequest, ReasonMalformed)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.NotEmpty(t, got)
		})
	}
}

// TestParseBearerAcceptsMultipleSeparatorSpaces covers RFC 7235's
// `auth-scheme 1*SP token68`: one or more spaces are legal between the scheme
// and the credential, so "Bearer  <token>" must parse rather than be rejected.
func TestParseBearerAcceptsMultipleSeparatorSpaces(t *testing.T) {
	t.Parallel()

	for _, hv := range []string{"Bearer " + testToken, "Bearer  " + testToken, "Bearer   " + testToken} {
		got, err := ParseBearer(hv)
		require.NoError(t, err, "1*SP between scheme and credential is legal (RFC 7235)")
		assert.Equal(t, testToken, got)
	}
}

// TestValidateAfterCloseFailsFast covers the shutdown-hang finding: the jwx
// cache's controller goroutines stop when the validator's lifetime context is
// canceled, so a Lookup carrying only the request context would block forever
// on a channel with no receiver. Validate must report CodeUnavailable promptly
// instead.
func TestValidateAfterCloseFailsFast(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	token := rsaKey.mint(t, js.srv.URL)
	v.Close()

	done := make(chan error, 1)
	go func() {
		_, e := v.Validate(context.Background(), token)
		done <- e
	}()
	select {
	case e := <-done:
		requireAuthnError(t, e, CodeUnavailable, ReasonKeysUnavailable)
	case <-time.After(5 * time.Second):
		t.Fatal("Validate hung after Close instead of failing fast")
	}
}

// TestValidateUnblocksOnConcurrentClose covers the same hazard from the other
// side: a Close racing an in-flight Validate must let that request finish rather
// than leave it parked on a stopped controller.
func TestValidateUnblocksOnConcurrentClose(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)

	// An unknown kid forces the recovery path, which touches the cache more than
	// a plain hit would.
	stranger := mintRSA(t, "stranger")
	token := stranger.mint(t, js.srv.URL)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = v.Validate(context.Background(), token)
	}()
	v.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("an in-flight Validate did not unblock after a concurrent Close")
	}
}

// TestIatZeroDoesNotBypassLifetime covers the iat:0 finding: 0 is a valid
// NumericDate (the Unix epoch), but jwt.MapClaims.GetIssuedAt reports it as
// absent, which silently skipped the lifetime check no matter how distant exp
// was.
func TestIatZeroDoesNotBypassLifetime(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	cfg := js.configFor()
	cfg.MaxTokenLifetime = time.Hour
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	token := rsaKey.mint(t, js.srv.URL,
		withClaim(claimIat, 0),
		withClaim(claimExp, time.Now().Add(24*time.Hour).Unix()))
	_, err = v.Validate(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonLifetime)
}

// TestAudiencesClonedAtConstruction covers the aliasing finding: Config is
// copied by value, but the Audiences slice shared its backing array with the
// caller, so mutating it afterwards rewrote the trusted policy (and raced
// Validate while doing it).
func TestAudiencesClonedAtConstruction(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	cfg := js.configFor()
	cfg.Audiences = []string{testAPIAud}
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	// Rewrite the caller's slice to an audience the validator must NOT trust.
	cfg.Audiences[0] = "https://attacker.example.com"

	token := rsaKey.mint(t, js.srv.URL, withClaim(claimAud, "https://attacker.example.com"))
	_, err = v.Validate(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonAudience)

	// And the originally configured audience still validates.
	_, err = v.Validate(context.Background(), rsaKey.mint(t, js.srv.URL))
	require.NoError(t, err)
}

// --- hardening policies: RSA strength, JWKS staleness, token type ----------

// TestWeakRSAKeyFromProviderRejected below is the only test that reaches
// rejectWeakRSA. jwx >= 3.2.0 validates the modulus in jwk.Parse, so a
// sub-2048-bit key in a fetched JWKS never becomes a usable jwk.Key and no public
// jwx API can construct one to test with; on the JWKS path such a key is rejected
// as rejectExport instead, which TestWeakKeyDoesNotDisqualifyItsSiblings covers.
// keyTypeMatchesAlg keeps its own floor as defence-in-depth for consumers on older
// jwx; the other ineligibility causes on that path are covered by
// TestKeyUsageFilter and TestKeyOpsFilter.

// TestStrongRSAKeyStillAccepted is the control for the floor.
func TestStrongRSAKeyStillAccepted(t *testing.T) {
	t.Parallel()

	strong := mintRSABits(t, "strong", 2048)
	js := newJWKSServer(t, strong.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	_, err = v.Validate(context.Background(), strong.mint(t, js.srv.URL))
	require.NoError(t, err)
}

// TestWeakRSAKeyFromProviderRejected applies the RFC 7518 §3.3 strength floor to
// in-process keys: a KeyProvider is trusted, but not trusted to be correctly
// configured. This is the only path on which the floor is still reachable — see
// the note above TestStrongRSAKeyStillAccepted.
func TestWeakRSAKeyFromProviderRejected(t *testing.T) {
	t.Parallel()

	priv, token := mintRawRSA(t, "weak", 1024, validConfig().Issuer)
	kp := &fakeKeyProvider{keys: []PublicKey{{KeyID: "weak", Key: priv.Public()}}}
	cfg := providerConfig(t, kp)
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	_, err = v.Validate(context.Background(), token)
	require.Error(t, err, "a sub-2048-bit provider key must not verify a token")
	// The key is present under that kid but below the floor, so the failure names
	// the strength problem rather than the signature or the kid.
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	assert.Contains(t, err.Error(), "2048-bit minimum",
		"the log-side detail must name the actual cause")
}

// rsaJWKJSON renders pub as a raw JWK object, bypassing jwk.Import — which
// validates the modulus — so a sub-2048-bit key can be placed in a served JWKS.
func rsaJWKJSON(t *testing.T, kid string, pub *rsa.PublicKey) map[string]string {
	t.Helper()
	return map[string]string{
		"kty": "RSA",
		"kid": kid,
		"alg": "RS256",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// TestWeakKeyDoesNotDisqualifyItsSiblings covers the reason this package turns
// jwx's strict key-set parsing off: with it on, the sub-2048-bit key below fails
// to parse and takes the whole set with it. Measured with the option removed, the
// failure lands on NewValidator — "failed to fetch JWKS: ... rsa modulus too
// small" — because construction fetches synchronously and fails closed. So an IdP
// publishing one weak key does not merely get that key rejected, it stops the
// resource server from starting at all, however good the other keys are.
//
// The weak key is served first so it occupies the position that fails the set.
func TestWeakKeyDoesNotDisqualifyItsSiblings(t *testing.T) {
	t.Parallel()

	js := newJWKSServer(t)
	good := mintRSA(t, "good")
	weakPriv, weakToken := mintRawRSA(t, "weak", 1024, js.srv.URL)
	doc, err := json.Marshal(map[string]any{"keys": []map[string]string{
		rsaJWKJSON(t, "weak", &weakPriv.PublicKey),
		rsaJWKJSON(t, "good", &good.priv.PublicKey),
	}})
	require.NoError(t, err)
	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	})

	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err, "one unusable key must not make the JWKS unparseable")
	t.Cleanup(v.Close)

	_, err = v.Validate(context.Background(), good.mint(t, js.srv.URL))
	require.NoError(t, err, "a token signed by the good key must still validate")

	// The retained placeholder for the weak key cannot verify anything: it reports
	// kty RSA, so jwk.Export is reached and fails, which is rejectExport. The
	// distinction that matters is that this is an invalid-token verdict about one
	// key, not an unavailable-keys verdict about the whole set.
	_, err = v.Validate(context.Background(), weakToken)
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
}

// TestKeyUnsupportedDetailIsLogSafe guards the boundary the reason-threading
// could have widened by accident: the cause reaches Error(), which is documented
// as log-safe, so it must name a PROPERTY of the key and never key material,
// JWKS contents, or unescaped attacker input.
//
// It runs on the provider path because a weak RSA key is the most obvious thing
// that could leak a modulus, and that is the only path one can still be built on.
func TestKeyUnsupportedDetailIsLogSafe(t *testing.T) {
	t.Parallel()

	priv, token := mintRawRSA(t, "weak", 1024, validConfig().Issuer)
	kp := &fakeKeyProvider{keys: []PublicKey{{KeyID: "weak", Key: priv.Public()}}}
	v, err := NewValidator(context.Background(), providerConfig(t, kp))
	require.NoError(t, err)
	t.Cleanup(v.Close)

	_, err = v.Validate(context.Background(), token)
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	detail := err.Error()

	assert.NotContains(t, detail, priv.N.String(), "the modulus must never appear")
	for _, ctrl := range []string{"\r", "\n", "\x00"} {
		assert.NotContains(t, detail, ctrl, "no control characters in a log-safe detail")
	}
	// It should still be useful: the cause has to be in there.
	assert.Contains(t, detail, "2048-bit minimum")
}

// TestMaxJWKSStalenessRejectsRevokedKeyAfterOutage covers the staleness bound:
// the cache keeps serving its last good key set after every failed refresh, so
// without a bound a key revoked at the IdP stays trusted for the whole outage.
func TestMaxJWKSStalenessRejectsRevokedKeyAfterOutage(t *testing.T) {
	t.Parallel()

	compromised := mintRSA(t, "compromised")
	js := newJWKSServer(t, compromised.jwk)
	cfg := js.configFor()
	cfg.MaxJWKSStaleness = 50 * time.Millisecond // tiny, so the test need not wait
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)
	token := compromised.mint(t, js.srv.URL)

	// While the issuer is reachable the bound must NOT bite, even though the
	// window is far shorter than the refresh interval: exceeding it triggers a
	// refresh, which succeeds.
	time.Sleep(2 * cfg.MaxJWKSStaleness)
	_, err = v.Validate(context.Background(), token)
	require.NoError(t, err, "a healthy issuer must never trip the staleness bound")

	// Now the issuer becomes unreachable. Once the bound elapses with no
	// successful fetch, the cached key must stop being trusted.
	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	assert.Eventually(t, func() bool {
		setLastRefresh(v, time.Now().Add(-2*refreshFloor)) // allow a refresh attempt
		_, err := v.Validate(context.Background(), token)
		var authnErr *Error
		return errors.As(err, &authnErr) && authnErr.Reason == ReasonKeysStale
	}, 3*time.Second, 50*time.Millisecond,
		"a revoked key must stop validating once cached material exceeds MaxJWKSStaleness")
}

// TestStalenessBoundDisabledByDefault is the availability half: with the bound
// off (the default), an unreachable issuer must NOT break validation of tokens
// signed by already-cached keys.
func TestStalenessBoundDisabledByDefault(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)
	cfg := js.configFor()
	require.Zero(t, cfg.MaxJWKSStaleness, "the bound must be off by default")
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)
	token := key.mint(t, js.srv.URL)

	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	setLastRefresh(v, time.Now().Add(-2*refreshFloor))
	_, err = v.Validate(context.Background(), token)
	require.NoError(t, err,
		"with the bound disabled an issuer outage must not break validation of cached keys")
}

// typAccessToken is RFC 9068's access-token media type.
const typAccessToken = "at+jwt"

// TestAcceptedTokenTypes covers the typ gate, including the ID-token
// substitution it exists to stop.
func TestAcceptedTokenTypes(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)

	t.Run("unset accepts any typ", func(t *testing.T) {
		t.Parallel()
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)
		t.Cleanup(v.Close)
		for _, typ := range []string{"JWT", typAccessToken, "id_token+jwt", "anything"} {
			_, err := v.Validate(context.Background(), key.mint(t, js.srv.URL, withHeader("typ", typ)))
			require.NoError(t, err, "typ %q must be accepted when the gate is unset", typ)
		}
	})

	t.Run("configured gate", func(t *testing.T) {
		t.Parallel()
		cfg := js.configFor()
		cfg.AcceptedTokenTypes = []string{typAccessToken}
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		accepted := []any{typAccessToken, "AT+JWT", "application/" + typAccessToken, typApplicationUpperAccessToken}
		for _, typ := range accepted {
			_, err := v.Validate(context.Background(), key.mint(t, js.srv.URL, withHeader("typ", typ)))
			require.NoError(t, err, "typ %v must match the accepted type (case- and prefix-insensitive)", typ)
		}

		// The substitution this gate exists to stop.
		_, err = v.Validate(context.Background(), key.mint(t, js.srv.URL, withHeader("typ", "id_token+jwt")))
		requireAuthnError(t, err, CodeInvalidToken, ReasonTokenType)

		_, err = v.Validate(context.Background(), key.mint(t, js.srv.URL, withHeader("typ", "JWT")))
		requireAuthnError(t, err, CodeInvalidToken, ReasonTokenType)

		// A missing typ cannot satisfy a gate that demands a positive statement.
		_, err = v.Validate(context.Background(), key.mint(t, js.srv.URL))
		requireAuthnError(t, err, CodeInvalidToken, ReasonTokenType)

		// Nor can a non-string typ.
		_, err = v.Validate(context.Background(), key.mint(t, js.srv.URL, withHeader("typ", 42)))
		requireAuthnError(t, err, CodeInvalidToken, ReasonTokenType)
	})
}

func TestValidateTokenTypeOptions(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)
	payload, err := json.Marshal(defaultClaims(js.srv.URL))
	require.NoError(t, err)

	tests := []struct {
		name         string
		header       string
		allow        []string
		deny         []string
		allowMissing bool
		want         Reason
	}{
		{"missing typ allowed", testHeaderWithoutTyp, []string{typAccessToken}, nil, true, ""},
		{"missing typ refused by default", testHeaderWithoutTyp, []string{typAccessToken}, nil, false, ReasonTokenType},
		{"empty typ is not missing", `{"alg":"RS256","kid":"k1","typ":""}`, []string{typAccessToken}, nil, true, ReasonTokenType},
		{"listed typ accepted", testHeaderAccessTokenTyp, []string{typAccessToken}, nil, true, ""},
		{"extra denied typ", testHeaderExtraDeniedTyp, nil, []string{typExtraDenied}, false, ReasonTokenKind},
		{"extra denied typ with allow list", testHeaderExtraDeniedTyp, []string{typAccessToken}, []string{typExtraDenied}, true, ReasonTokenKind},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := js.configFor()
			cfg.AcceptedTokenTypes = tt.allow
			cfg.DeniedTokenTypes = tt.deny
			cfg.AllowMissingTokenType = tt.allowMissing
			v, err := NewValidator(context.Background(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)

			token := signRaw(t, jwt.SigningMethodRS256, key.priv, []byte(tt.header), payload)
			p, err := v.Validate(context.Background(), token)
			if tt.want != "" {
				requireAuthnError(t, err, CodeInvalidToken, tt.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, testSubject, p.Subject)
		})
	}
}

// TestParseBearerChecksLengthBeforeScanning pins the check ORDER: an oversized
// credential must be rejected on length without first walking every byte, so the
// work done is not proportional to attacker-chosen input. Both paths yield the
// same Code/Reason, so this asserts on the detail message — the only observable
// difference.
func TestParseBearerChecksLengthBeforeScanning(t *testing.T) {
	t.Parallel()

	// Oversized AND full of control characters: either check would reject it, so
	// which message comes back tells us which ran first.
	oversized := strings.Repeat("\x00", maxTokenLength+1)
	_, err := ParseBearer("Bearer " + oversized)
	requireAuthnError(t, err, CodeInvalidRequest, ReasonMalformed)
	assert.Contains(t, err.Error(), "exceeds",
		"the O(1) length bound must run before the O(n) character scan")
	// And the credential still never appears in the error.
	assert.NotContains(t, err.Error(), "\x00")
}

// TestKeyUnsupportedVsUnknownKID pins the distinction the reason exists for. It
// has to hold in BOTH directions: a key that is present-but-unusable must not be
// reported as an unknown kid, and a genuinely absent kid must not start being
// reported as an unsupported key.
func TestKeyUnsupportedVsUnknownKID(t *testing.T) {
	t.Parallel()

	// `use: enc` is the unusability trigger rather than a weak modulus: it is
	// equally permanent, but jwx validates the modulus during jwk.Parse (>= 3.2.0)
	// and would reject a short key before this package could classify it.
	encOnly := mintRSA(t, "present-but-enc")
	require.NoError(t, encOnly.jwk.Set(jwk.KeyUsageKey, "enc"))
	js := newJWKSServer(t, encOnly.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)

	t.Run("present but unusable is key_unsupported", func(t *testing.T) {
		t.Parallel()
		_, err := v.Validate(context.Background(), encOnly.mint(t, js.srv.URL))
		requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
	})

	t.Run("genuinely absent kid is still unknown_kid", func(t *testing.T) {
		t.Parallel()
		stranger := mintRSA(t, "no-such-kid")
		_, err := v.Validate(context.Background(), stranger.mint(t, js.srv.URL))
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
	})
}

// TestKeyRejectionStringsAreSafe checks every cause string directly, so a future
// value added to the enum cannot quietly introduce something unsafe or empty.
func TestKeyRejectionStringsAreSafe(t *testing.T) {
	t.Parallel()

	for r := rejectNone; r <= rejectExport; r++ {
		s := r.String()
		assert.NotEmpty(t, s, "cause %d must describe itself", r)
		for _, ctrl := range []string{"\r", "\n", "\x00", "\x1b"} {
			assert.NotContains(t, s, ctrl, "cause %d must be log-safe", r)
		}
	}
	// The zero value must not read as a failure, since it means "eligible".
	assert.Equal(t, "eligible", rejectNone.String())
}

// TestValidateSurvivesCloseRace covers a Close landing while Validate is
// reading the JWKS cache. jwkfetch type-asserts the resource its stopped
// controller returns, which panicked. Callers validate in a loop until the
// validator reports it is gone; each call must return a principal or a
// CodeUnavailable error, and nothing may panic. Run under -race.
func TestValidateSurvivesCloseRace(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	js := newJWKSServer(t, rsaKey.jwk)
	token := rsaKey.mint(t, js.srv.URL)

	const iterations, callers = 30, 16
	for range iterations {
		v, err := NewValidator(context.Background(), js.configFor())
		require.NoError(t, err)

		var served atomic.Int32
		var wg sync.WaitGroup
		errs := make(chan error, callers)
		for range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					_, err := v.Validate(context.Background(), token)
					if err != nil {
						errs <- err
						return
					}
					served.Add(1)
				}
			}()
		}
		// Close once calls are demonstrably in flight, not before they start.
		for served.Load() < callers {
			runtime.Gosched()
		}
		v.Close()
		wg.Wait()
		close(errs)

		for err := range errs {
			var authnErr *Error
			require.ErrorAs(t, err, &authnErr)
			assert.Equal(t, CodeUnavailable, authnErr.Code)
			assert.Equal(t, ReasonKeysUnavailable, authnErr.Reason)
		}
	}
}

func TestSubjectFallback(t *testing.T) {
	t.Parallel()

	fallbackOrder := []string{clientAZP, clientCIDClaim, clientIDClaim}

	newFallbackValidator := func(t *testing.T, fallbacks []string, mutate ...func(*Config)) (rsaPair, *jwksServer, *Validator) {
		t.Helper()
		key := mintRSA(t, "rsa-1")
		js := newJWKSServer(t, key.jwk)
		cfg := js.configFor()
		cfg.SubjectFallbackClaims = fallbacks
		for _, fn := range mutate {
			fn(&cfg)
		}
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)
		return key, js, v
	}

	t.Run("default rejects missing or invalid sub even when client claims are present", func(t *testing.T) {
		t.Parallel()
		key, js, v := newFallbackValidator(t, nil)

		cases := []struct {
			name string
			opt  mintOption
		}{
			{name: "missing sub", opt: withoutClaim(claimSub)},
			{name: "empty sub", opt: withClaim(claimSub, "")},
			{name: "null sub", opt: withClaim(claimSub, nil)},
			{name: "numeric sub", opt: withClaim(claimSub, 123)},
			{name: "boolean sub", opt: withClaim(claimSub, true)},
			{name: "array sub", opt: withClaim(claimSub, []any{"alice"})},
			{name: "object sub", opt: withClaim(claimSub, map[string]any{"id": "alice"})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				tok := key.mint(t, js.srv.URL, tc.opt,
					withClaim(clientAZP, "azp-client"),
					withClaim(clientCIDClaim, "cid-client"),
					withClaim(clientIDClaim, "id-client"))
				_, err := v.Validate(context.Background(), tok)
				requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)
			})
		}
	})

	t.Run("sub wins over fallback claims", func(t *testing.T) {
		t.Parallel()
		key, js, v := newFallbackValidator(t, fallbackOrder)
		tok := key.mint(t, js.srv.URL,
			withClaim(claimSub, "user-123"),
			withClaim(clientAZP, "azp-client"),
			withClaim(clientCIDClaim, "cid-client"),
			withClaim(clientIDClaim, "id-client"))
		p, err := v.Validate(context.Background(), tok)
		require.NoError(t, err)
		assert.Equal(t, "user-123", p.Subject)
		assert.Equal(t, claimSub, p.SubjectClaim)
	})

	t.Run("whitespace-only and padded sub preserved verbatim regardless of fallback", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []struct {
			name      string
			fallbacks []string
		}{
			{name: "default without fallback", fallbacks: nil},
			{name: "with fallback enabled", fallbacks: fallbackOrder},
		} {
			t.Run(mode.name, func(t *testing.T) {
				t.Parallel()
				key, js, v := newFallbackValidator(t, mode.fallbacks)
				for _, subVal := range []string{"   ", " user-1 "} {
					tok := key.mint(t, js.srv.URL,
						withClaim(claimSub, subVal),
						withClaim(clientAZP, "azp-client"))
					p, err := v.Validate(context.Background(), tok)
					require.NoError(t, err)
					assert.Equal(t, subVal, p.Subject)
					assert.Equal(t, claimSub, p.SubjectClaim)
				}
			})
		}
	})

	t.Run("present invalid or empty sub fails closed without falling back", func(t *testing.T) {
		t.Parallel()
		key, js, v := newFallbackValidator(t, fallbackOrder)

		cases := []struct {
			name string
			val  any
		}{
			{name: "empty string", val: ""},
			{name: "null value", val: nil},
			{name: "number", val: 42},
			{name: "boolean", val: false},
			{name: "array", val: []any{"user-1"}},
			{name: "object", val: map[string]any{"id": "user-1"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				tok := key.mint(t, js.srv.URL,
					withClaim(claimSub, tc.val),
					withClaim(clientAZP, "azp-client"),
					withClaim(clientIDClaim, "id-client"))
				_, err := v.Validate(context.Background(), tok)
				requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)
			})
		}
	})

	t.Run("fallback precedence and malformed fallback handling", func(t *testing.T) {
		t.Parallel()
		const (
			azpSvc = "azp-svc"
			cidSvc = "cid-svc"
			idSvc  = "id-svc"
		)
		key, js, v := newFallbackValidator(t, fallbackOrder)

		cases := []struct {
			name        string
			opts        []mintOption
			wantSubject string
			wantClaim   string
		}{
			{
				name: "first fallback azp wins",
				opts: []mintOption{
					withClaim(clientAZP, azpSvc),
					withClaim(clientCIDClaim, cidSvc),
					withClaim(clientIDClaim, idSvc),
				},
				wantSubject: azpSvc,
				wantClaim:   clientAZP,
			},
			{
				name: "second fallback cid wins when azp absent",
				opts: []mintOption{
					withClaim(clientCIDClaim, cidSvc),
					withClaim(clientIDClaim, idSvc),
				},
				wantSubject: cidSvc,
				wantClaim:   clientCIDClaim,
			},
			{
				name: "third fallback client_id wins when earlier absent",
				opts: []mintOption{
					withClaim(clientIDClaim, idSvc),
				},
				wantSubject: idSvc,
				wantClaim:   clientIDClaim,
			},
			{
				name: "empty earlier fallback skipped",
				opts: []mintOption{
					withClaim(clientAZP, ""),
					withClaim(clientCIDClaim, cidSvc),
				},
				wantSubject: cidSvc,
				wantClaim:   clientCIDClaim,
			},
			{
				name: "whitespace-only earlier fallback skipped",
				opts: []mintOption{
					withClaim(clientAZP, "   \t\n "),
					withClaim(clientCIDClaim, cidSvc),
				},
				wantSubject: cidSvc,
				wantClaim:   clientCIDClaim,
			},
			{
				name: "null earlier fallback skipped",
				opts: []mintOption{
					withClaim(clientAZP, nil),
					withClaim(clientIDClaim, idSvc),
				},
				wantSubject: idSvc,
				wantClaim:   clientIDClaim,
			},
			{
				name: "non-string earlier fallbacks skipped",
				opts: []mintOption{
					withClaim(clientAZP, 123),
					withClaim(clientCIDClaim, []any{cidSvc}),
					withClaim(clientIDClaim, idSvc),
				},
				wantSubject: idSvc,
				wantClaim:   clientIDClaim,
			},
			{
				name: "non-blank fallback with surrounding spaces kept verbatim",
				opts: []mintOption{
					withClaim(clientAZP, " svc-padded "),
				},
				wantSubject: " svc-padded ",
				wantClaim:   clientAZP,
			},
			{
				name: "all fallback claims absent rejected",
				opts: nil,
			},
			{
				name: "only empty fallback rejected",
				opts: []mintOption{withClaim(clientAZP, "")},
			},
			{
				name: "only whitespace fallback rejected",
				opts: []mintOption{withClaim(clientAZP, "   "), withClaim(clientCIDClaim, "\t\n")},
			},
			{
				name: "only null fallback rejected",
				opts: []mintOption{withClaim(clientAZP, nil)},
			},
			{
				name: "only non-string fallbacks rejected",
				opts: []mintOption{
					withClaim(clientAZP, true),
					withClaim(clientCIDClaim, 99),
					withClaim(clientIDClaim, map[string]any{"k": "v"}),
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				opts := append([]mintOption{withoutClaim(claimSub)}, tc.opts...)
				tok := key.mint(t, js.srv.URL, opts...)
				p, err := v.Validate(context.Background(), tok)
				if tc.wantSubject == "" {
					requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)
					assert.Contains(t, err.Error(), `"azp"`)
					assert.Contains(t, err.Error(), `"cid"`)
					assert.Contains(t, err.Error(), `"client_id"`)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tc.wantSubject, p.Subject)
				assert.Equal(t, tc.wantClaim, p.SubjectClaim)
				assert.Equal(t, MethodBearerJWT, p.Method())
				assert.Equal(t, Verification{KeySource: KeySourceJWKS, Audience: testAPIAud, IssuerEnforced: true}, p.Verification)
				// Original verified claims and RawClaim must remain untouched (no synthetic "sub").
				_, hasSub := p.Claims[claimSub]
				assert.False(t, hasSub, "Principal.Claims must not synthesize sub")
				_, hasRawSub := p.RawClaim(claimSub)
				assert.False(t, hasRawSub, "Principal.RawClaim must report sub absent")
			})
		}
	})

	t.Run("configured fallback order is respected", func(t *testing.T) {
		t.Parallel()
		key, js, v := newFallbackValidator(t, []string{clientIDClaim, clientAZP})
		tok := key.mint(t, js.srv.URL, withoutClaim(claimSub),
			withClaim(clientAZP, "azp-svc"),
			withClaim(clientIDClaim, "id-svc"))
		p, err := v.Validate(context.Background(), tok)
		require.NoError(t, err)
		assert.Equal(t, "id-svc", p.Subject)
		raw, found := p.RawClaim(clientIDClaim)
		require.True(t, found)
		assert.Equal(t, `"id-svc"`, string(raw))
	})

	t.Run("works with Checks and RequireClient", func(t *testing.T) {
		t.Parallel()
		clientCheck, err := RequireClient([]string{"allowed-svc"}, clientAZP, clientCIDClaim, clientIDClaim)
		require.NoError(t, err)

		var sawSub bool
		var checkCalls atomic.Int32
		// Placed BEFORE clientCheck so checkCalls proves whether any Check ran.
		inspectCheck := CheckFunc(func(claims map[string]any, _ time.Time) error {
			checkCalls.Add(1)
			_, sawSub = claims[claimSub]
			return nil
		})

		key, js, v := newFallbackValidator(t, fallbackOrder, func(c *Config) {
			c.Checks = []Check{inspectCheck, clientCheck}
		})

		// Allowed machine token without sub passes both subject fallback and RequireClient.
		okTok := key.mint(t, js.srv.URL, withoutClaim(claimSub), withClaim(clientIDClaim, "allowed-svc"))
		p, err := v.Validate(context.Background(), okTok)
		require.NoError(t, err)
		assert.Equal(t, "allowed-svc", p.Subject)
		assert.False(t, sawSub, "Check must see original claims without synthesized sub")
		assert.Equal(t, int32(1), checkCalls.Load())
		gotClient, err := clientCheck.ClientID(p.Claims)
		require.NoError(t, err)
		assert.Equal(t, "allowed-svc", gotClient)

		// Unallowed client fails with ReasonCheck wrapping ErrClientNotAllowed.
		deniedTok := key.mint(t, js.srv.URL, withoutClaim(claimSub), withClaim(clientIDClaim, "other-svc"))
		_, err = v.Validate(context.Background(), deniedTok)
		requireAuthnError(t, err, CodeInvalidToken, ReasonCheck)
		require.ErrorIs(t, err, ErrClientNotAllowed)
		assert.Equal(t, int32(2), checkCalls.Load())

		// Conflicting azp and client_id passes ordered subject fallback, then
		// RequireClient rejects the disagreement with ReasonCheck / ErrClientConflict.
		conflictTok := key.mint(t, js.srv.URL, withoutClaim(claimSub),
			withClaim(clientAZP, "allowed-svc"),
			withClaim(clientIDClaim, "other-svc"))
		_, err = v.Validate(context.Background(), conflictTok)
		requireAuthnError(t, err, CodeInvalidToken, ReasonCheck)
		require.ErrorIs(t, err, ErrClientConflict)
		assert.Equal(t, int32(3), checkCalls.Load())

		// Missing both sub and fallback fails with ReasonSubject before ANY Check runs.
		before := checkCalls.Load()
		noSubTok := key.mint(t, js.srv.URL, withoutClaim(claimSub))
		_, err = v.Validate(context.Background(), noSubTok)
		requireAuthnError(t, err, CodeInvalidToken, ReasonSubject)
		assert.Equal(t, before, checkCalls.Load(), "Checks must not run when subject resolution fails")
	})

	t.Run("works with ProviderOnly", func(t *testing.T) {
		t.Parallel()
		key := mintRSA(t, "k1")
		cfg := providerTrust("p", validConfig().Issuer, key).Config
		cfg.SubjectFallbackClaims = fallbackOrder
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		tok := key.mint(t, cfg.Issuer, withoutClaim(claimSub), withClaim(clientCIDClaim, "provider-client"))
		p, err := v.Validate(context.Background(), tok)
		require.NoError(t, err)
		assert.Equal(t, "provider-client", p.Subject)
		assert.Equal(t, clientCIDClaim, p.SubjectClaim)
		assert.Equal(t, KeySourceProvider, p.Verification.KeySource)
	})

	t.Run("works with ExpiredTokenAdmission", func(t *testing.T) {
		t.Parallel()
		key := mintRSA(t, "k1")
		cfg := providerTrust("p", validConfig().Issuer, key).Config
		cfg.SubjectFallbackClaims = fallbackOrder
		exp := time.Unix(admissionExpiryUnix, 0)

		var observedSubject, observedSubjectClaim atomic.Value
		var admitCalls atomic.Int32
		cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
			MaxAge: admissionMaxAge,
			Admit: func(_ context.Context, p Principal) bool {
				admitCalls.Add(1)
				observedSubject.Store(p.Subject)
				observedSubjectClaim.Store(p.SubjectClaim)
				return true
			},
		}
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		// Expired token with missing sub and valid fallback is admitted with resolved Subject and SubjectClaim.
		tok := mintExpiringToken(t, key, cfg.Issuer, exp, withoutClaim(claimSub), withClaim(clientAZP, "expired-svc"))
		p, err := v.validateAt(context.Background(), tok, exp.Add(time.Minute))
		require.NoError(t, err)
		assert.Equal(t, "expired-svc", observedSubject.Load())
		assert.Equal(t, clientAZP, observedSubjectClaim.Load())
		assert.Equal(t, "expired-svc", p.Subject)
		assert.Equal(t, clientAZP, p.SubjectClaim)
		assert.False(t, p.AdmittedAfterExpiry.IsZero())
		assert.Equal(t, int32(1), admitCalls.Load())

		// Expired token with neither sub nor fallback keeps original ReasonExpired without calling Admit.
		noSubTok := mintExpiringToken(t, key, cfg.Issuer, exp, withoutClaim(claimSub))
		_, err = v.validateAt(context.Background(), noSubTok, exp.Add(time.Minute))
		requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
		assert.Equal(t, int32(1), admitCalls.Load())

		// Expired token with present invalid/empty sub and valid fallback keeps original ReasonExpired without calling Admit.
		for _, badSub := range []any{"", nil, 123} {
			badSubTok := mintExpiringToken(t, key, cfg.Issuer, exp,
				withClaim(claimSub, badSub),
				withClaim(clientAZP, "expired-svc"))
			_, err = v.validateAt(context.Background(), badSubTok, exp.Add(time.Minute))
			requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
		}
		assert.Equal(t, int32(1), admitCalls.Load())
	})
}
