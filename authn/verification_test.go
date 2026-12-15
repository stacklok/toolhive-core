// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testOtherAud = "https://other.example.com"

func newVerificationTestValidator(t *testing.T, cfg Config) *Validator {
	t.Helper()
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)
	return v
}

func TestPrincipalVerificationKeySource(t *testing.T) {
	t.Parallel()

	jwksKey := mintRSA(t, "from-jwks")
	providerKey := mintRSA(t, "from-provider")
	sharedJWKS, sharedProvider := mintRSA(t, "shared"), mintRSA(t, "shared")

	for _, tt := range []struct {
		name     string
		jwks     rsaPair
		provider *rsaPair
		token    rsaPair
		want     KeySource
	}{
		{name: "JWKS only", jwks: jwksKey, token: jwksKey, want: KeySourceJWKS},
		{name: "provider hit", jwks: jwksKey, provider: &providerKey, token: providerKey, want: KeySourceProvider},
		{name: "provider miss falls through to JWKS", jwks: jwksKey, provider: &providerKey, token: jwksKey,
			want: KeySourceJWKS},
		{name: "same kid in both sources", jwks: sharedJWKS, provider: &sharedProvider, token: sharedProvider,
			want: KeySourceProvider},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			js := newJWKSServer(t, tt.jwks.jwk)
			cfg := js.configFor()
			if tt.provider != nil {
				kid, _ := tt.provider.jwk.KeyID()
				cfg.KeyProvider = &fakeKeyProvider{keys: []PublicKey{{KeyID: kid, Key: tt.provider.priv.Public()}}}
			}
			v := newVerificationTestValidator(t, cfg)

			p, err := v.Validate(context.Background(), tt.token.mint(t, js.srv.URL))
			require.NoError(t, err)
			assert.Equal(t, Verification{KeySource: tt.want, Audience: testAPIAud, IssuerEnforced: true}, p.Verification)
		})
	}
}

// TestPrincipalVerificationProviderKeyNoFallback checks that a provider key
// that fails to verify the signature is an error, never a fallback to the
// JWKS. Otherwise a JWKS-verified token could be reported as provider-verified.
func TestPrincipalVerificationProviderKeyNoFallback(t *testing.T) {
	t.Parallel()

	tokenKey, decoy := mintRSA(t, "shared"), mintRSA(t, "shared")
	js := newJWKSServer(t, tokenKey.jwk)
	cfg := js.configFor()
	cfg.KeyProvider = &fakeKeyProvider{keys: []PublicKey{{KeyID: "shared", Key: decoy.priv.Public()}}}
	v := newVerificationTestValidator(t, cfg)

	p, err := v.Validate(context.Background(), tokenKey.mint(t, js.srv.URL))
	requireAuthnError(t, err, CodeInvalidToken, ReasonSignature)
	assert.Zero(t, p.Verification)
}

func TestPrincipalVerificationAudience(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		audiences []string
		anyAud    bool
		aud       any
		want      string
	}{
		{name: "single string", audiences: []string{testAPIAud}, aud: testAPIAud, want: testAPIAud},
		{name: "configured order wins over token order", audiences: []string{testAPIAud, testOtherAud},
			aud: []any{testOtherAud, testAPIAud}, want: testAPIAud},
		{name: "only the second configured audience present", audiences: []string{testAPIAud, testOtherAud},
			aud: []any{"https://unrelated.example.com", testOtherAud}, want: testOtherAud},
		{name: "AllowAnyAudience leaves it empty", anyAud: true, aud: testAPIAud},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := mintRSA(t, "k1")
			js := newJWKSServer(t, key.jwk)
			cfg := js.configFor()
			cfg.Audiences, cfg.AllowAnyAudience = tt.audiences, tt.anyAud
			v := newVerificationTestValidator(t, cfg)

			p, err := v.Validate(context.Background(), key.mint(t, js.srv.URL, withClaim(claimAud, tt.aud)))
			require.NoError(t, err)
			assert.Equal(t, tt.want, p.Verification.Audience)
		})
	}
}

func TestPrincipalVerificationIssuerNotEnforced(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)
	cfg := js.configFor()
	cfg.Issuer = "" // JWKSURL-only: iss is not checked.
	v := newVerificationTestValidator(t, cfg)

	p, err := v.Validate(context.Background(), key.mint(t, "https://anything.example.com"))
	require.NoError(t, err)
	assert.Equal(t, Verification{KeySource: KeySourceJWKS, Audience: testAPIAud}, p.Verification)
}

func TestPrincipalVerificationExpiredAdmission(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	cfg := providerTrust("a", validConfig().Issuer, key).Config
	exp := time.Unix(admissionExpiryUnix, 0)
	var observed Principal
	cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
		MaxAge: admissionMaxAge,
		Admit: func(_ context.Context, p Principal) bool {
			observed = p
			return true
		},
	}
	v := newVerificationTestValidator(t, cfg)

	p, err := v.validateAt(context.Background(), mintExpiringToken(t, key, cfg.Issuer, exp), exp.Add(time.Minute))
	require.NoError(t, err)
	want := Verification{KeySource: KeySourceProvider, Audience: testAPIAud, IssuerEnforced: true}
	assert.Equal(t, want, observed.Verification, "the Admit candidate must carry the verification facts")
	assert.Equal(t, want, p.Verification)
	assert.False(t, p.AdmittedAfterExpiry.IsZero())
}

func TestTrustSetPrincipalVerification(t *testing.T) {
	t.Parallel()

	jwksIssuer := newTSIssuer(t)
	const providerIssuer = "https://provider.example.com"
	providerKey := mintRSA(t, "k1")
	s := newSet(t, []Trust{jwksIssuer.trust("jwks"), providerTrust("provider", providerIssuer, providerKey)})

	for _, tt := range []struct {
		token string
		trust string
		want  KeySource
	}{
		{token: jwksIssuer.mint(t), trust: "jwks", want: KeySourceJWKS},
		{token: providerKey.mint(t, providerIssuer), trust: "provider", want: KeySourceProvider},
	} {
		p, err := s.Verify(context.Background(), tt.token)
		require.NoError(t, err)
		assert.Equal(t, tt.trust, p.Trust.ID)
		assert.Equal(t, Verification{KeySource: tt.want, Audience: testAPIAud, IssuerEnforced: true}, p.Verification)
	}
}

func TestPrincipalVerificationZeroValue(t *testing.T) {
	t.Parallel()

	var p Principal
	assert.Equal(t, KeySourceNone, p.Verification.KeySource)
	assert.Empty(t, p.Verification.Audience)
	assert.False(t, p.Verification.IssuerEnforced)
}
