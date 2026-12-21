// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/authn/internal/authnint"
)

func TestIssuerlessValidatorConfig(t *testing.T) {
	t.Parallel()
	base := Config{ProviderOnly: true, KeyProvider: &fakeKeyProvider{}, Audiences: []string{"a"}}
	_, err := ValidateConfig(base)
	require.ErrorContains(t, err, "requires an issuer")
	_, err = NewValidator(t.Context(), base)
	require.ErrorContains(t, err, "requires an issuer")

	for _, tt := range []struct {
		name, wantErr string
		change        func(*Config)
	}{
		{name: "valid issuerless config"},
		{"configured issuer", "requires provider_only and an empty issuer", func(c *Config) { c.Issuer = validConfig().Issuer }},
		{"not provider only", "requires provider_only and an empty issuer", func(c *Config) { c.ProviderOnly = false }},
		{"no provider", "requires a key provider", func(c *Config) { c.KeyProvider = nil }},
		{"no audience", "at least one audience is required", func(c *Config) { c.Audiences = nil }},
		{"fetch-only setting", "jwks_url must not be set", func(c *Config) { c.JWKSURL = "https://keys.example/jwks" }},
		{"expired token admission", "does not allow expired_token_admission", func(c *Config) {
			c.ExpiredTokenAdmission = &ExpiredTokenAdmission{
				MaxAge: 2 * time.Minute,
				Admit:  func(context.Context, Principal) bool { return true },
			}
		}},
		{"subject fallback claims", "does not allow subject_fallback_claims", func(c *Config) {
			c.SubjectFallbackClaims = []string{clientAZP}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base
			if tt.change != nil {
				tt.change(&cfg)
			}
			got, err := authnint.NewIssuerlessValidator(cfg)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			v := got.(*Validator)
			assert.Equal(t, defaultLeeway, v.cfg.Leeway)
			assert.Nil(t, v.httpClient)
			assert.Nil(t, v.jwksCache)
		})
	}
}

func TestIssuerlessValidateAt(t *testing.T) {
	t.Parallel()
	key := mintRSA(t, "issuerless")
	now := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name    string
		options []mintOption
		want    Reason
	}{
		{name: "without issuer", options: []mintOption{withoutClaim(claimIss)}},
		{name: "ignores issuer claim type", options: []mintOption{withClaim(claimIss, 42)}},
		{name: "audience still required", options: []mintOption{withoutClaim(claimAud)}, want: ReasonAudience},
		{name: "expiration still required", options: []mintOption{withoutClaim(claimExp)}, want: ReasonExpirationMissing},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{ProviderOnly: true, Audiences: []string{"a"},
				KeyProvider: &fakeKeyProvider{keys: []PublicKey{{KeyID: "issuerless", Key: key.priv.Public()}}}}
			v, err := authnint.NewIssuerlessValidator(cfg)
			require.NoError(t, err)
			cfg.Audiences[0] = testChanged
			opts := append([]mintOption{withClaim(claimAud, "a"), withClaim(claimIat, now.Unix()),
				withClaim(claimExp, now.Add(time.Minute).Unix())}, tt.options...)
			raw := key.mint(t, validConfig().Issuer, opts...)
			got, err := authnint.ValidateAt(t.Context(), v, raw, now)
			if tt.want != "" {
				requireAuthnError(t, err, CodeInvalidToken, tt.want)
				return
			}
			require.NoError(t, err)
			p := got.(Principal)
			assert.Equal(t, MethodBearerJWT, p.Method())
			assert.Equal(t, testSubject, p.Subject)
			_, err = v.(*Validator).Validate(t.Context(), raw)
			requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
		})
	}
}

func TestPrincipalMethodProvenance(t *testing.T) {
	t.Parallel()
	assert.Equal(t, MethodUnknown, (Principal{}).Method())
	for _, method := range []AuthMethod{MethodBearerJWT, MethodSPIFFEJWT, MethodSPIFFEX509} {
		t.Run(string(method), func(t *testing.T) {
			t.Parallel()
			p := Principal{Trust: TrustRef{TrustDomain: "example.org"}}
			authnint.StampMethod(&p, string(method))
			assert.Equal(t, method, p.Method())
			data, err := json.Marshal(p)
			require.NoError(t, err)
			assert.NotContains(t, string(data), string(method))
			var fresh Principal
			require.NoError(t, json.Unmarshal(data, &fresh))
			assert.Equal(t, MethodUnknown, fresh.Method())
			assert.Equal(t, p.Trust, fresh.Trust)
			require.NoError(t, json.Unmarshal(data, &p))
			assert.Equal(t, method, p.Method())
		})
	}
}

func TestBridgeNewError(t *testing.T) {
	t.Parallel()
	cause := errors.New("bad header")
	for _, notOpaque := range []bool{false, true} {
		t.Run(fmt.Sprint(notOpaque), func(t *testing.T) {
			t.Parallel()
			err := authnint.NewError(string(CodeInvalidToken), string(ReasonMalformed), notOpaque, cause)
			requireAuthnError(t, err, CodeInvalidToken, ReasonMalformed)
			assert.ErrorIs(t, err, cause)
			assert.Equal(t, !notOpaque, PossiblyOpaque(err))
		})
	}
}

func TestBearerPeekingClassifications(t *testing.T) {
	t.Parallel()
	const validHeader = `{"alg":"RS256"}`
	for _, tt := range []struct {
		name, header, payload string
		route                 bool
		want                  Reason
		opaque                bool
	}{
		{name: "null header", header: testJSONNull, payload: "{}", want: ReasonUnsupportedAlg},
		{name: "null payload", header: validHeader, payload: testJSONNull, route: true, want: ReasonUnknownIssuer},
		{name: "array payload", header: validHeader, payload: "[]", route: true, want: ReasonMalformed, opaque: true},
		{name: "alg gate before payload", header: `{"alg":"private-value"}`, payload: "not JSON", want: ReasonUnsupportedAlg},
		{name: "strict JSON failure", header: `{"private-value":1,"private-value":2}`, payload: "{}", want: ReasonMalformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			kp := &fakeKeyProvider{}
			cfg := Config{Issuer: validConfig().Issuer, ProviderOnly: true, KeyProvider: kp, Audiences: []string{"a"}}
			raw := base64.RawURLEncoding.EncodeToString([]byte(tt.header)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(tt.payload)) + ".AA"
			var err error
			if tt.route {
				s := newSet(t, []Trust{{ID: "route", Config: cfg}})
				_, err = s.Verify(t.Context(), raw)
			} else {
				v, buildErr := NewValidator(t.Context(), cfg)
				require.NoError(t, buildErr)
				t.Cleanup(v.Close)
				_, err = v.Validate(t.Context(), raw)
			}
			requireAuthnError(t, err, CodeInvalidToken, tt.want)
			assert.Equal(t, tt.opaque, PossiblyOpaque(err))
			assert.NotContains(t, err.Error(), "private-value")
			assert.Zero(t, kp.calls)
		})
	}
}
