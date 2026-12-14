// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

const (
	bundleTestNullJSON       = "null"
	bundleTestPublicKeyError = "public key"
)

func TestParseBundleJSONStructure(t *testing.T) {
	t.Parallel()
	const (
		ignored     = `{"use":"sig"}`
		invalidJSON = "invalid bundle JSON"
		invalidKeys = "keys must be an array"
	)
	atLimit := strings.Repeat(ignored+",", maxBundleKeys-1) + ignored
	tests := []struct {
		name, input, wantErr string
	}{
		{name: "empty", input: `{ "keys": [ ] }`},
		{name: "at limit", input: `{"keys":[` + atLimit + `]}`},
		{name: "over limit", input: `{"keys":[` + atLimit + `,` + ignored + `]}`, wantErr: "too many bundle keys"},
		{name: "missing keys", input: `{}`, wantErr: invalidKeys},
		{name: "null keys", input: `{"keys":null}`, wantErr: invalidKeys},
		{name: "object keys", input: `{"keys":{}}`, wantErr: invalidKeys},
		{name: "null entry", input: `{"keys":[null]}`, wantErr: "JWK must be an object"},
		{name: "non-object entry", input: `{"keys":[42]}`, wantErr: "JWK must be an object"},
		{name: "non-object root", input: `[]`, wantErr: "must be a JSON object"},
		{name: "null root", input: bundleTestNullJSON, wantErr: "must be a JSON object"},
		{name: "duplicate member", input: `{"keys":[],"keys":[]}`, wantErr: invalidJSON},
		{name: "duplicate in ignored entry", input: `{"keys":[{"canary":0,"canary":1}]}`, wantErr: invalidJSON},
		{name: "trailing value", input: `{"keys":[]} {}`, wantErr: invalidJSON},
		{name: "invalid UTF-8 in member value", input: "{\"keys\":[],\"note\":\"\xff\"}", wantErr: invalidJSON},
		{name: "lone surrogate", input: `{"keys":[],"note":"\ud800"}`, wantErr: invalidJSON},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseBundleJSON([]byte(tt.input))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NotContains(t, err.Error(), "canary")
				return
			}
			require.NoError(t, err)
			require.Equal(t, parsedBundle{}, got)
		})
	}
}

func TestParseBundleJSONMetadata(t *testing.T) {
	t.Parallel()
	const badSequence = "sequence"
	tests := []struct {
		name, fields, wantErr string
		sequence              uint64
		noSequence            bool
	}{
		{name: "zero", fields: `"spiffe_sequence":0,"spiffe_refresh_hint":0`},
		{name: "max", fields: `"spiffe_sequence": 18446744073709551615, "spiffe_refresh_hint": 9223372036`,
			sequence: math.MaxUint64},
		{name: "max minus one", fields: `"spiffe_sequence":18446744073709551614,"spiffe_refresh_hint":30`,
			sequence: math.MaxUint64 - 1},
		{name: "sequence null", fields: `"spiffe_sequence":null`, wantErr: badSequence},
		{name: "sequence negative", fields: `"spiffe_sequence":-1`, wantErr: badSequence},
		{name: "sequence fraction", fields: `"spiffe_sequence":1.5`, wantErr: badSequence},
		{name: "sequence overflow", fields: `"spiffe_sequence":18446744073709551616`, wantErr: badSequence},
		// spiffe_refresh_hint is ignored, whatever its value.
		{name: "hint ignored null", fields: `"spiffe_refresh_hint":null`, noSequence: true},
		{name: "hint ignored scientific", fields: `"spiffe_refresh_hint":1e2`, noSequence: true},
		{name: "hint ignored string", fields: `"spiffe_refresh_hint":"30"`, noSequence: true},
		{name: "hint ignored overflow", fields: `"spiffe_refresh_hint":9223372037`, noSequence: true},
		{name: "hint ignored negative", fields: `"spiffe_refresh_hint":-5`, noSequence: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseBundleJSON([]byte(`{"keys":[],` + tt.fields + `}`))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, "invalid bundle "+tt.wantErr)
				return
			}
			require.NoError(t, err)
			if tt.noSequence {
				require.Nil(t, got.sequence)
				return
			}
			require.NotNil(t, got.sequence)
			require.Equal(t, tt.sequence, *got.sequence)
		})
	}
}

func TestParseBundleJSONSkipOrder(t *testing.T) {
	t.Parallel()
	got, err := parseBundleJSON([]byte(`{"keys":[
		{"use":"wit-svid","kty":"oct","d":"ignored"},
		{"use":"sig","kty":{},"priv":"ignored"},
		{"d":"ignored"},
		{"use":"jwt-svid","kty":"AKP","d":"ignored"},
		{"use":"jwt-svid","kty":"EC","crv":"secp256k1","d":"ignored"},
		{"use":"jwt-svid","kty":"OKP","d":"ignored"},
		{"use":"x509-svid","kty":"OKP","crv":"X25519","priv":"ignored"}
	]}`))
	require.NoError(t, err)
	require.Equal(t, Bundle{}, got.bundle)
}

func TestParseBundleJSONJWTAuthorities(t *testing.T) {
	t.Parallel()
	rsaKey := &jwtTestRSA(t).PublicKey
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	base := bundleTestJWK(t, rsaKey, bundleJWTUse)
	base[jwk.KeyIDKey] = jwtTestKID
	weakModulus := base64.RawURLEncoding.EncodeToString(weak.N.Bytes())
	const (
		canary       = "sensitive-canary"
		privateParam = "private key parameter"
		badOps       = "key operations"
	)
	tests := []struct {
		name    string
		fields  map[string]any
		wantErr string
	}{
		{name: "no alg"},
		{name: "unknown alg", fields: map[string]any{jwk.AlgorithmKey: "future", jwk.KeyOpsKey: []string{string(jwk.KeyOpVerify), "encrypt"}}},
		{name: "empty kid", fields: map[string]any{jwk.KeyIDKey: ""}, wantErr: "requires a key ID"},
		{name: "non-string kid", fields: map[string]any{jwk.KeyIDKey: 42}, wantErr: "requires a key ID"},
		{name: "null kty", fields: map[string]any{jwk.KeyTypeKey: nil}, wantErr: "requires a key type"},
		{name: "symmetric", fields: map[string]any{jwk.KeyTypeKey: "oct", "k": canary}, wantErr: "symmetric"},
		{name: "private field", fields: map[string]any{"d": canary}, wantErr: privateParam},
		{name: "private field null", fields: map[string]any{"p": nil}, wantErr: privateParam},
		{name: "nonstandard private field", fields: map[string]any{"priv": canary}, wantErr: privateParam},
		{name: "no verify", fields: map[string]any{jwk.KeyOpsKey: []string{"encrypt"}}, wantErr: badOps},
		{name: "null operations", fields: map[string]any{jwk.KeyOpsKey: nil}, wantErr: badOps},
		{name: "null operation element", fields: map[string]any{jwk.KeyOpsKey: []any{string(jwk.KeyOpVerify), nil}}, wantErr: badOps},
		{name: "non-array operations", fields: map[string]any{jwk.KeyOpsKey: string(jwk.KeyOpVerify)}, wantErr: badOps},
		{name: "empty alg", fields: map[string]any{jwk.AlgorithmKey: ""}, wantErr: "algorithm"},
		{name: "null alg", fields: map[string]any{jwk.AlgorithmKey: nil}, wantErr: "algorithm"},
		{name: "malformed modulus", fields: map[string]any{"n": canary + "!", jwk.KeyIDKey: canary},
			wantErr: bundleTestPublicKeyError},
		{name: "invalid exponent", fields: map[string]any{"e": "Ag"}, wantErr: bundleTestPublicKeyError},
		{name: "oversized exponent", fields: map[string]any{"e": "AQAAAAAAAAEAAQ"}, wantErr: bundleTestPublicKeyError},
		{name: "weak RSA", fields: map[string]any{"n": weakModulus}, wantErr: bundleTestPublicKeyError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entry := maps.Clone(base)
			maps.Copy(entry, tt.fields)
			got, err := parseBundleJSON(bundleTestJSON(t, entry))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NotContains(t, err.Error(), canary)
				return
			}
			require.NoError(t, err)
			require.Len(t, got.bundle.JWTAuthorities, 1)
			key := got.bundle.JWTAuthorities[0]
			require.Equal(t, jwtTestKID, key.KeyID)
			alg, _ := tt.fields[jwk.AlgorithmKey].(string)
			require.Equal(t, alg, key.Alg)
			require.True(t, rsaKey.Equal(key.Key))
		})
	}
	t.Run("duplicate kid", func(t *testing.T) {
		t.Parallel()
		entry := maps.Clone(base)
		entry[jwk.KeyIDKey] = canary
		_, err := parseBundleJSON(bundleTestJSON(t, entry, entry))
		require.ErrorContains(t, err, "duplicate JWT authority key ID")
		require.NotContains(t, err.Error(), canary)
	})
}

func TestParseBundleJSONECKeys(t *testing.T) {
	t.Parallel()
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			entry := bundleTestJWK(t, key.Public(), bundleJWTUse)
			entry[jwk.KeyIDKey] = jwtTestKID
			ignored := map[string]any{jwk.KeyUsageKey: bundleJWTUse, jwk.KeyTypeKey: "AKP", jwk.KeyIDKey: jwtTestKID, "d": "ignored"}
			got, err := parseBundleJSON(bundleTestJSON(t, ignored, entry, ignored))
			require.NoError(t, err)
			require.Len(t, got.bundle.JWTAuthorities, 1)
			require.True(t, key.PublicKey.Equal(got.bundle.JWTAuthorities[0].Key))
			entry["x"] = base64.RawURLEncoding.EncodeToString(make([]byte, (curve.Params().BitSize+7)/8))
			entry["y"] = entry["x"] // (0, 0) is not on any of these curves.
			_, err = parseBundleJSON(bundleTestJSON(t, entry))
			require.ErrorContains(t, err, "public key")
		})
	}
}

func TestParseBundleJSONCertificates(t *testing.T) {
	t.Parallel()
	cert, key := x509TestRoot(t, 1)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edCert := x509TestIssue(t, x509TestTemplate(2, true), edKey, nil, nil)
	good := base64.StdEncoding.EncodeToString(cert.Raw)
	leafKey := x509TestKey(t)
	leafCert := x509TestIssue(t, x509TestTemplate(9, false), leafKey, cert, key)
	leaf := base64.StdEncoding.EncodeToString(leafCert.Raw)
	leafMatching := bundleTestJWK(t, leafKey.Public(), bundleX509Use)
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	p224Leaf := base64.StdEncoding.EncodeToString(x509TestIssue(t, x509TestTemplate(10, false), p224Key, cert, key).Raw)
	p224Entry := map[string]any{jwk.KeyTypeKey: bundleEC, jwk.KeyUsageKey: bundleX509Use, jwk.ECDSACrvKey: "P-224"}
	other := bundleTestJWK(t, x509TestKey(t).Public(), bundleX509Use)
	minimal := map[string]any{jwk.KeyTypeKey: bundleEC, jwk.KeyUsageKey: bundleX509Use}
	matching := bundleTestJWK(t, key.Public(), bundleX509Use)
	edwards := bundleTestJWK(t, edKey.Public(), bundleX509Use)
	const (
		badEncoding = "sensitive-cert!"
		badArray    = "array of strings"
	)
	tests := []struct {
		name    string
		entry   map[string]any
		chain   any
		wantDER []byte
		wantErr string
	}{
		{name: "missing chain", entry: minimal},
		{name: "empty chain", entry: minimal, chain: []string{}},
		{name: "minimal", entry: minimal, chain: []string{good, badEncoding}, wantDER: cert.Raw},
		{name: "matching coordinates", entry: matching, chain: []string{good}, wantDER: cert.Raw},
		{name: "Ed25519 coordinates", entry: edwards, chain: []string{base64.StdEncoding.EncodeToString(edCert.Raw)},
			wantDER: edCert.Raw},
		{name: "mismatch", entry: other, chain: []string{good}, wantErr: "does not match certificate"},
		{name: "partial", entry: map[string]any{jwk.KeyUsageKey: bundleX509Use, jwk.KeyTypeKey: bundleEC, jwk.ECDSACrvKey: "P-256"},
			chain: []string{good}, wantErr: bundleTestPublicKeyError},
		{name: "non-array", entry: minimal, chain: good, wantErr: badArray},
		{name: "null chain", entry: minimal, chain: json.RawMessage(bundleTestNullJSON), wantErr: badArray},
		{name: "null later chain element", entry: minimal, chain: []any{good, nil}, wantDER: cert.Raw},
		{name: "non-string later chain element", entry: minimal, chain: []any{good, 42}, wantDER: cert.Raw},
		{name: "null first chain element", entry: minimal, chain: []any{nil, good}, wantErr: "start with a string"},
		{name: "non-string first chain element", entry: minimal, chain: []any{42, good}, wantErr: "start with a string"},
		{name: "non-CA unsupported curve without crv ignored", entry: minimal, chain: []string{p224Leaf}},
		{name: "non-CA unsupported curve with crv ignored", entry: p224Entry, chain: []string{p224Leaf}},
		{name: "non-CA minimal", entry: minimal, chain: []string{leaf}, wantErr: "not a CA certificate"},
		{name: "non-CA matching coordinates", entry: leafMatching, chain: []string{leaf}, wantErr: "not a CA certificate"},
		{name: "invalid first encoding", entry: minimal, chain: []string{badEncoding, good}, wantErr: "certificate encoding"},
		{name: "invalid first DER", entry: minimal, chain: []string{"YQ==", good}, wantErr: "invalid bundle certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entry := maps.Clone(tt.entry)
			if tt.chain != nil {
				entry["x5c"] = tt.chain
			}
			got, err := parseBundleJSON(bundleTestJSON(t, entry))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NotContains(t, err.Error(), badEncoding)
				return
			}
			require.NoError(t, err)
			require.Empty(t, got.bundle.JWTAuthorities)
			if tt.wantDER == nil {
				require.Empty(t, got.bundle.X509Authorities)
				return
			}
			require.Len(t, got.bundle.X509Authorities, 1)
			require.Equal(t, tt.wantDER, got.bundle.X509Authorities[0].Raw)
		})
	}
}

func TestParseBundleJSONMinimalCertificates(t *testing.T) {
	t.Parallel()
	ecCert, signer := x509TestRoot(t, 1)
	rsaCert := x509TestIssue(t, x509TestTemplate(2, true), jwtTestRSA(t), ecCert, signer)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edCert := x509TestIssue(t, x509TestTemplate(3, true), edKey, ecCert, signer)
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	p224Cert := x509TestIssue(t, x509TestTemplate(4, true), p224Key, ecCert, signer)

	for _, tt := range []struct {
		name, kty string
		der       []byte
		wantErr   bool
		ignored   bool
	}{
		{name: "RSA", kty: bundleRSA, der: rsaCert.Raw},
		{name: "EC", kty: bundleEC, der: ecCert.Raw},
		{name: "Ed25519", kty: bundleOKP, der: edCert.Raw},
		{name: "RSA declared for EC", kty: bundleRSA, der: ecCert.Raw, wantErr: true},
		{name: "EC declared for Ed25519", kty: bundleEC, der: edCert.Raw, wantErr: true},
		{name: "OKP declared for RSA", kty: bundleOKP, der: rsaCert.Raw, wantErr: true},
		{name: "unsupported EC curve", kty: bundleEC, der: p224Cert.Raw, ignored: true},
		{name: "RSA declared for unsupported EC curve", kty: bundleRSA, der: p224Cert.Raw, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entry := map[string]any{
				jwk.KeyUsageKey: bundleX509Use, jwk.KeyTypeKey: tt.kty,
				jwk.X509CertChainKey: []string{base64.StdEncoding.EncodeToString(tt.der)},
			}
			got, err := parseBundleJSON(bundleTestJSON(t, entry))
			if tt.wantErr {
				require.ErrorContains(t, err, "key type does not match certificate public key")
				return
			}
			require.NoError(t, err)
			if tt.ignored {
				require.Equal(t, Bundle{}, got.bundle)
				return
			}
			require.Len(t, got.bundle.X509Authorities, 1)
			require.Equal(t, tt.der, got.bundle.X509Authorities[0].Raw)
		})
	}
}

func TestParsedBundleEqual(t *testing.T) {
	t.Parallel()
	certA, signerA := x509TestRoot(t, 1)
	certB, signerB := x509TestRoot(t, 2)
	a := bundleTestJWK(t, signerA.Public(), bundleJWTUse)
	b := bundleTestJWK(t, signerB.Public(), bundleJWTUse)
	a[jwk.KeyIDKey], b[jwk.KeyIDKey] = "a", "b"
	ca := map[string]any{
		jwk.KeyUsageKey: bundleX509Use, jwk.KeyTypeKey: bundleEC,
		jwk.X509CertChainKey: []string{base64.StdEncoding.EncodeToString(certA.Raw)},
	}
	cb := map[string]any{
		jwk.KeyUsageKey: bundleX509Use, jwk.KeyTypeKey: bundleEC,
		jwk.X509CertChainKey: []string{base64.StdEncoding.EncodeToString(certB.Raw)},
	}
	original, err := parseBundleJSON(bundleTestJSON(t, cb, b, ca, a, cb))
	require.NoError(t, err)
	require.Len(t, original.bundle.X509Authorities, 2)
	require.Negative(t, bytes.Compare(original.bundle.X509Authorities[0].Raw, original.bundle.X509Authorities[1].Raw))
	require.Equal(t, "a", original.bundle.JWTAuthorities[0].KeyID)

	changedAlg := maps.Clone(a)
	changedAlg[jwk.AlgorithmKey] = "ES256"
	changedKid := maps.Clone(a)
	changedKid[jwk.KeyIDKey] = "different"
	changedKey := maps.Clone(b)
	changedKey[jwk.KeyIDKey] = a[jwk.KeyIDKey]
	for _, tt := range []struct {
		name string
		keys []map[string]any
		want bool
	}{
		{name: "reordered with metadata changes", keys: []map[string]any{a, b, ca, cb}, want: true},
		{name: "changed alg", keys: []map[string]any{changedAlg, b, ca, cb}},
		{name: "changed kid", keys: []map[string]any{changedKid, b, ca, cb}},
		{name: "changed key", keys: []map[string]any{changedKey, b, ca, cb}},
		{name: "changed cert", keys: []map[string]any{a, b, ca, ca}},
		{name: "removed JWT authority", keys: []map[string]any{a, ca, cb}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := bundleTestJSON(t, tt.keys...)
			data = append(data[:len(data)-1], `,"spiffe_refresh_hint":30,"spiffe_sequence":1}`...)
			parsed, err := parseBundleJSON(data)
			require.NoError(t, err)
			require.Equal(t, tt.want, original.equal(parsed))
		})
	}
}

func bundleTestJWK(t *testing.T, key crypto.PublicKey, use string) map[string]any {
	t.Helper()
	j, err := jwk.Import[jwk.Key](key)
	require.NoError(t, err)
	data, err := json.Marshal(j)
	require.NoError(t, err)
	var entry map[string]any
	require.NoError(t, json.Unmarshal(data, &entry))
	entry[jwk.KeyUsageKey] = use
	return entry
}

func bundleTestJSON(t *testing.T, entries ...map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"keys": entries})
	require.NoError(t, err)
	return data
}
