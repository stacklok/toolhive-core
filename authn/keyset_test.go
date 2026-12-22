// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type staticKeyProvider []PublicKey

func (p staticKeyProvider) PublicKeys(_ context.Context) ([]PublicKey, error) {
	return p, nil
}

func marshalJWKS(t *testing.T, keys ...any) []byte {
	t.Helper()
	doc, err := json.Marshal(map[string]any{jwkKeysMember: keys})
	require.NoError(t, err)
	return doc
}

func TestParseKeySetAcceptedTypesAndMetadata(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	require.NoError(t, rsaKey.jwk.Set(jwk.KeyUsageKey, jwk.ForSignature))
	require.NoError(t, rsaKey.jwk.Set(jwk.AlgorithmKey, testAlgRS256))
	require.NoError(t, rsaKey.jwk.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpVerify}))

	ec256 := mintECCurve(t, "ec-256", elliptic.P256())
	ec384 := mintECCurve(t, "ec-384", elliptic.P384())
	require.NoError(t, ec384.jwk.Set(jwk.AlgorithmKey, testAlgES384))
	ec521 := mintECCurve(t, "ec-521", elliptic.P521())
	require.NoError(t, ec521.jwk.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign, jwk.KeyOpVerify}))

	edKey := mintEd(t, "ed-1")
	require.NoError(t, edKey.jwk.Set(jwk.AlgorithmKey, algEdDSA))

	kidlessRSA := mintRSA(t, "")
	require.NoError(t, kidlessRSA.jwk.Remove(jwk.KeyIDKey))

	dup1 := mintRSA(t, "dup")
	dup2 := mintEC(t, "dup")

	doc := marshalJWKS(t,
		rsaKey.jwk,
		ec256.jwk,
		ec384.jwk,
		ec521.jwk,
		edKey.jwk,
		kidlessRSA.jwk,
		dup1.jwk,
		dup2.jwk,
	)

	got, err := ParseKeySet(doc)
	require.NoError(t, err)
	require.Len(t, got, 8)

	assert.Equal(t, "rsa-1", got[0].KeyID)
	assert.Equal(t, testAlgRS256, got[0].Alg)
	assert.IsType(t, (*rsa.PublicKey)(nil), got[0].Key)
	assert.True(t, rsaKey.priv.PublicKey.Equal(got[0].Key))

	assert.Equal(t, "ec-256", got[1].KeyID)
	assert.Empty(t, got[1].Alg)
	assert.IsType(t, (*ecdsa.PublicKey)(nil), got[1].Key)
	assert.True(t, ec256.priv.PublicKey.Equal(got[1].Key))

	assert.Equal(t, "ec-384", got[2].KeyID)
	assert.Equal(t, testAlgES384, got[2].Alg)
	assert.True(t, ec384.priv.PublicKey.Equal(got[2].Key))

	assert.Equal(t, "ec-521", got[3].KeyID)
	assert.Empty(t, got[3].Alg)
	assert.True(t, ec521.priv.PublicKey.Equal(got[3].Key))

	assert.Equal(t, "ed-1", got[4].KeyID)
	assert.Equal(t, algEdDSA, got[4].Alg)
	assert.IsType(t, ed25519.PublicKey(nil), got[4].Key)
	assert.True(t, edKey.priv.Public().(ed25519.PublicKey).Equal(got[4].Key))

	assert.Empty(t, got[5].KeyID)
	assert.True(t, kidlessRSA.priv.PublicKey.Equal(got[5].Key))

	assert.Equal(t, "dup", got[6].KeyID)
	assert.True(t, dup1.priv.PublicKey.Equal(got[6].Key))
	assert.Equal(t, "dup", got[7].KeyID)
	assert.True(t, dup2.priv.PublicKey.Equal(got[7].Key))
}

func TestParseKeySetFiltersUnusableKeys(t *testing.T) {
	t.Parallel()

	good := mintRSA(t, "good")

	encKey := mintRSA(t, "enc")
	require.NoError(t, encKey.jwk.Set(jwk.KeyUsageKey, jwk.ForEncryption))

	rsaKty := jwa.RSA().String()
	rsaN := base64.RawURLEncoding.EncodeToString(good.priv.N.Bytes())
	rsaE := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})

	emptyUseKey := map[string]any{
		jwk.KeyTypeKey:  rsaKty,
		jwk.KeyIDKey:    "empty-use",
		jwk.KeyUsageKey: "",
		"n":             rsaN,
		"e":             rsaE,
	}

	signOnlyKey := mintRSA(t, "sign-only")
	require.NoError(t, signOnlyKey.jwk.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign}))

	emptyOpsKey := map[string]any{
		jwk.KeyTypeKey: rsaKty,
		jwk.KeyIDKey:   "empty-ops",
		jwk.KeyOpsKey:  []string{},
		"n":            rsaN,
		"e":            rsaE,
	}

	weakRSA, _ := mintRawRSA(t, "weak-1024", 1024, validConfig().Issuer)
	weak1536, _ := mintRawRSA(t, "weak-1536", 1536, validConfig().Issuer)

	evenExpRSA := rsaJWKJSON(t, "even-exp", &good.priv.PublicKey)
	evenExpRSA["e"] = base64.RawURLEncoding.EncodeToString([]byte{2})

	evenMod := new(big.Int).Set(good.priv.N)
	evenMod.SetBit(evenMod, 0, 0)
	evenModRSA := rsaJWKJSON(t, "even-mod", &rsa.PublicKey{N: evenMod, E: good.priv.E})

	hugeExpRSA := rsaJWKJSON(t, "huge-exp", &good.priv.PublicKey)
	// 0x80000001 = 2^31 + 1: odd, fits in 64-bit int, exceeds math.MaxInt32.
	hugeExpRSA["e"] = base64.RawURLEncoding.EncodeToString([]byte{0x80, 0x00, 0x00, 0x01})

	rsaWithECAlg := mintRSA(t, "rsa-es256")
	require.NoError(t, rsaWithECAlg.jwk.Set(jwk.AlgorithmKey, testAlgES256))

	ec256With384Alg := mintECCurve(t, "ec256-es384", elliptic.P256())
	require.NoError(t, ec256With384Alg.jwk.Set(jwk.AlgorithmKey, testAlgES384))

	rsaWithHS256 := mintRSA(t, "rsa-hs256")
	require.NoError(t, rsaWithHS256.jwk.Set(jwk.AlgorithmKey, "HS256"))

	rsaWithNoneAlg := map[string]any{
		jwk.KeyTypeKey:   rsaKty,
		jwk.KeyIDKey:     "rsa-none",
		jwk.AlgorithmKey: jwa.NoSignature().String(),
		"n":              rsaN,
		"e":              rsaE,
	}

	rsaWithEmptyAlg := map[string]any{
		jwk.KeyTypeKey:   rsaKty,
		jwk.KeyIDKey:     "rsa-empty-alg",
		jwk.AlgorithmKey: "",
		"n":              rsaN,
		"e":              rsaE,
	}

	edWithECAlg := mintEd(t, "ed-es256")
	require.NoError(t, edWithECAlg.jwk.Set(jwk.AlgorithmKey, testAlgES256))

	x25519Key := okpJWK(t, "x25519", "X25519", 32)
	ed448Key := map[string]any{
		jwk.KeyTypeKey: jwa.OKP().String(),
		jwk.OKPCrvKey:  fmt.Sprintf("Ed%d", 448),
		jwk.KeyIDKey:   "ed448",
		"x":            base64.RawURLEncoding.EncodeToString(make([]byte, 57)),
	}
	p224Key := map[string]any{
		jwk.KeyTypeKey:  jwa.EC().String(),
		jwk.ECDSACrvKey: "P-224",
		jwk.KeyIDKey:    "p224",
		"x":             base64.RawURLEncoding.EncodeToString(make([]byte, 28)),
		"y":             base64.RawURLEncoding.EncodeToString(make([]byte, 28)),
	}
	badCoord := base64.RawURLEncoding.EncodeToString([]byte{0, 0, 0})
	malformedEC := map[string]any{
		jwk.KeyTypeKey:  jwa.EC().String(),
		jwk.ECDSACrvKey: jwa.P256().String(),
		jwk.KeyIDKey:    "bad-ec",
		"x":             badCoord,
		"y":             badCoord,
	}

	symKey, err := jwk.Import[jwk.Key]([]byte("super-secret-symmetric-key-bytes"))
	require.NoError(t, err)
	require.NoError(t, symKey.Set(jwk.KeyIDKey, "oct-1"))

	rsaPrivJWK, err := jwk.Import[jwk.Key](good.priv)
	require.NoError(t, err)
	require.NoError(t, rsaPrivJWK.Set(jwk.KeyIDKey, "rsa-priv"))

	ecPair := mintEC(t, "ec-priv")
	ecPrivJWK, err := jwk.Import[jwk.Key](ecPair.priv)
	require.NoError(t, err)
	require.NoError(t, ecPrivJWK.Set(jwk.KeyIDKey, "ec-priv"))

	edPair := mintEd(t, "ed-priv")
	edPrivJWK, err := jwk.Import[jwk.Key](edPair.priv)
	require.NoError(t, err)
	require.NoError(t, edPrivJWK.Set(jwk.KeyIDKey, "ed-priv"))

	unknownKty := map[string]any{jwk.KeyTypeKey: "FUTURE", jwk.KeyIDKey: "future-1"}

	unusable := []struct {
		name string
		key  any
	}{
		{"use enc", encKey.jwk},
		{"empty use", emptyUseKey},
		{"key_ops without verify", signOnlyKey.jwk},
		{"empty key_ops", emptyOpsKey},
		{"1024-bit RSA", rsaJWKJSON(t, "weak-1024", &weakRSA.PublicKey)},
		{"1536-bit RSA", rsaJWKJSON(t, "weak-1536", &weak1536.PublicKey)},
		{"even RSA exponent", evenExpRSA},
		{"even RSA modulus", evenModRSA},
		{"RSA exponent above MaxInt32", hugeExpRSA},
		{"RSA declaring ES256", rsaWithECAlg.jwk},
		{"P-256 declaring ES384", ec256With384Alg.jwk},
		{"RSA declaring HS256", rsaWithHS256.jwk},
		{"RSA declaring none", rsaWithNoneAlg},
		{"RSA declaring empty alg", rsaWithEmptyAlg},
		{"Ed25519 declaring ES256", edWithECAlg.jwk},
		{"OKP X25519", x25519Key},
		{"OKP Ed448", ed448Key},
		{"EC P-224", p224Key},
		{"malformed EC point", malformedEC},
		{"symmetric oct key", symKey},
		{"RSA private key", rsaPrivJWK},
		{"EC private key", ecPrivJWK},
		{"Ed25519 private key", edPrivJWK},
		{"unknown kty", unknownKty},
		{"non-object entry", 123},
	}

	for _, tt := range unusable {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Alone: returns an error because no usable key remains.
			got, err := ParseKeySet(marshalJWKS(t, tt.key))
			require.Error(t, err)
			assert.Nil(t, got)
			var authnErr *Error
			assert.NotErrorAs(t, err, &authnErr, "ParseKeySet returns ordinary errors, not *Error")

			// Alongside a valid sibling (bad key first): bad key is skipped and
			// the valid sibling is returned.
			got, err = ParseKeySet(marshalJWKS(t, tt.key, good.jwk))
			require.NoError(t, err, "unusable key must not disqualify valid siblings")
			require.Len(t, got, 1)
			assert.Equal(t, "good", got[0].KeyID)
			assert.True(t, good.priv.PublicKey.Equal(got[0].Key))
		})
	}
}

func TestParseKeySetDocumentErrors(t *testing.T) {
	t.Parallel()

	good := mintRSA(t, "good")
	bareJWK, err := json.Marshal(good.jwk)
	require.NoError(t, err)

	validJWKS := marshalJWKS(t, good.jwk)
	exactLimit := append(append([]byte(nil), validJWKS...), bytes.Repeat([]byte(" "), maxResponseBody-len(validJWKS))...)
	oversized := append(append([]byte(nil), validJWKS...), bytes.Repeat([]byte(" "), maxResponseBody-len(validJWKS)+1)...)

	t.Run("exact max size succeeds", func(t *testing.T) {
		t.Parallel()
		got, err := ParseKeySet(exactLimit)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "good", got[0].KeyID)
	})

	tests := []struct {
		name        string
		doc         []byte
		errContains string
	}{
		{"nil input", nil, ""},
		{"empty input", []byte{}, ""},
		{"invalid JSON", []byte("{not json"), ""},
		{"JSON null", []byte("null"), ""},
		{"JSON array", []byte("[]"), ""},
		{"JSON string", []byte(`"hello"`), ""},
		{"empty object missing keys", []byte("{}"), ""},
		{"bare single JWK without keys envelope", bareJWK, ""},
		{"keys is null", []byte(`{"keys":null}`), ""},
		{"keys is object", []byte(`{"keys":{}}`), ""},
		{"keys is string", []byte(`{"keys":"none"}`), ""},
		{"empty keys array", []byte(emptyJWKS), ""},
		{"trailing garbage", []byte(`{"keys":[]} trailing`), ""},
		{"exceeds max size", oversized, "exceeds"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := ParseKeySet(tt.doc)
			require.Error(t, err)
			if tt.errContains != "" {
				assert.Contains(t, err.Error(), tt.errContains)
			}
			assert.Nil(t, got)
			var authnErr *Error
			assert.NotErrorAs(t, err, &authnErr)
		})
	}
}

func TestParseKeySetEndToEndWithProviderOnlyValidator(t *testing.T) {
	t.Parallel()

	rsaKey := mintRSA(t, "rsa-1")
	ecKey := mintECCurve(t, "ec-384", elliptic.P384())
	edKey := mintEd(t, "ed-1")
	kidless := mintRSA(t, "")
	require.NoError(t, kidless.jwk.Remove(jwk.KeyIDKey))
	dupA := mintRSA(t, "shared")
	dupB := mintRSA(t, "shared")
	encKey := mintRSA(t, "enc")
	require.NoError(t, encKey.jwk.Set(jwk.KeyUsageKey, jwk.ForEncryption))

	doc := marshalJWKS(t, encKey.jwk, rsaKey.jwk, ecKey.jwk, edKey.jwk, kidless.jwk, dupA.jwk, dupB.jwk)
	keys, err := ParseKeySet(doc)
	require.NoError(t, err)

	cfg := validConfig()
	cfg.ProviderOnly = true
	cfg.KeyProvider = staticKeyProvider(keys)
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	tokens := []struct {
		name  string
		token string
	}{
		{testAlgRS256, rsaKey.mint(t, cfg.Issuer)},
		{"PS256 with untagged RSA", rsaKey.mint(t, cfg.Issuer, withMethod(jwt.SigningMethodPS256, rsaKey.priv))},
		{testAlgES384, ecKey.mint(t, cfg.Issuer, withMethod(jwt.SigningMethodES384, ecKey.priv))},
		{algEdDSA, edKey.mint(t, cfg.Issuer)},
		{"kid-less token", kidless.mint(t, cfg.Issuer, withKid(""))},
		{"duplicate kid first key", dupA.mint(t, cfg.Issuer)},
		{"duplicate kid second key", dupB.mint(t, cfg.Issuer)},
	}
	for _, tt := range tokens {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := v.Validate(context.Background(), tt.token)
			require.NoError(t, err)
			assert.Equal(t, testSubject, p.Subject)
			assert.Equal(t, KeySourceProvider, p.Verification.KeySource)
		})
	}
}

func TestParseKeySetUnknownKIDFallbackAfterIneligibleKeyDropped(t *testing.T) {
	t.Parallel()

	// The JWKS contains an ineligible key under kid "dropped-kid" and an
	// eligible signing key under kid "good-kid". ParseKeySet discards the
	// ineligible key, so a token carrying "dropped-kid" sees an unknown kid
	// rather than ReasonKeyUnsupported — allowing UnknownKIDFallback to verify
	// it against the remaining eligible key.
	dropped := mintRSA(t, "dropped-kid")
	require.NoError(t, dropped.jwk.Set(jwk.KeyUsageKey, jwk.ForEncryption))
	good := mintRSA(t, "good-kid")

	keys, err := ParseKeySet(marshalJWKS(t, dropped.jwk, good.jwk))
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "good-kid", keys[0].KeyID)

	token := good.mint(t, validConfig().Issuer, withKid("dropped-kid"))

	t.Run("without fallback reports unknown_kid", func(t *testing.T) {
		t.Parallel()
		cfg := validConfig()
		cfg.ProviderOnly = true
		cfg.KeyProvider = staticKeyProvider(keys)
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		_, err = v.Validate(context.Background(), token)
		requireAuthnError(t, err, CodeInvalidToken, ReasonUnknownKID)
	})

	t.Run("with UnknownKIDFallback verifies against eligible fallback key", func(t *testing.T) {
		t.Parallel()
		cfg := validConfig()
		cfg.ProviderOnly = true
		cfg.UnknownKIDFallback = true
		cfg.KeyProvider = staticKeyProvider(keys)
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		p, err := v.Validate(context.Background(), token)
		require.NoError(t, err)
		assert.Equal(t, testSubject, p.Subject)
		assert.Equal(t, KeySourceProvider, p.Verification.KeySource)
	})
}

func TestParseKeySetExactKIDNotEvictedByLeadingWildcards(t *testing.T) {
	t.Parallel()

	// Build a JWKS with maxKeyCandidates (8) kid-less RSA keys followed by the
	// exact kid match. Provider selection must prioritize the exact kid match
	// ahead of empty-KeyID wildcards so the token still verifies.
	jwks := make([]any, 0, maxKeyCandidates+1)
	for range maxKeyCandidates {
		k := mintRSA(t, "")
		require.NoError(t, k.jwk.Remove(jwk.KeyIDKey))
		jwks = append(jwks, k.jwk)
	}
	target := mintRSA(t, "exact-target")
	jwks = append(jwks, target.jwk)

	keys, err := ParseKeySet(marshalJWKS(t, jwks...))
	require.NoError(t, err)
	require.Len(t, keys, maxKeyCandidates+1)

	cfg := validConfig()
	cfg.ProviderOnly = true
	cfg.KeyProvider = staticKeyProvider(keys)
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	p, err := v.Validate(context.Background(), target.mint(t, cfg.Issuer))
	require.NoError(t, err)
	assert.Equal(t, testSubject, p.Subject)
	assert.Equal(t, KeySourceProvider, p.Verification.KeySource)
}
