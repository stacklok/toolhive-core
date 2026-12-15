// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/stacklok/toolhive-core/authn"
	"github.com/stacklok/toolhive-core/authn/internal/jwtpeek"
)

const (
	maxBundleKeys = 128
	bundleJWTUse  = "jwt-svid"
	bundleX509Use = "x509-svid"
	bundleRSA     = "RSA"
	bundleEC      = "EC"
	bundleOKP     = "OKP"
	bundleEd25519 = "Ed25519"
)

var (
	errBundlePublicKey = errors.New("spiffe: invalid bundle JWK public key")
	bundleKeyParams    = [...]string{"n", "e", jwk.ECDSACrvKey, "x", "y"}
)

type parsedBundle struct {
	bundle   Bundle
	sequence *uint64
}

func parseBundleJSON(data []byte) (parsedBundle, error) {
	if _, err := jwtpeek.CheckStrictJSON(data); err != nil {
		return parsedBundle{}, errors.New("spiffe: invalid bundle JSON")
	}
	obj, err := jwtpeek.DecodeObject(data)
	if err != nil {
		return parsedBundle{}, errors.New("spiffe: bundle must be a JSON object")
	}
	trimmed := bytes.TrimSpace(obj["keys"])
	var keys []json.RawMessage
	if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &keys) != nil {
		return parsedBundle{}, errors.New("spiffe: bundle keys must be an array")
	}
	if len(keys) > maxBundleKeys {
		return parsedBundle{}, errors.New("spiffe: too many bundle keys")
	}
	b, err := parseBundleMetadata(obj)
	if err != nil {
		return parsedBundle{}, err
	}
	if err := b.parseAuthorities(keys); err != nil {
		return parsedBundle{}, err
	}
	return b, nil
}

func parseBundleMetadata(obj map[string]json.RawMessage) (parsedBundle, error) {
	var b parsedBundle
	if raw, ok := obj["spiffe_sequence"]; ok {
		value, err := strconv.ParseUint(bundleDecimal(raw), 10, 64)
		if err != nil {
			return parsedBundle{}, errors.New("spiffe: invalid bundle sequence")
		}
		b.sequence = &value
	}
	// spiffe_refresh_hint is deliberately ignored; polling is driven by the host.
	return b, nil
}

// bundleDecimal returns an empty string for invalid input so strconv rejects it.
func bundleDecimal(raw json.RawMessage) string {
	value := bytes.TrimSpace(raw)
	for _, c := range value {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return string(value)
}

func (b *parsedBundle) parseAuthorities(keys []json.RawMessage) error {
	kids := make(map[string]struct{})
	for _, raw := range keys {
		obj, err := jwtpeek.DecodeObject(raw)
		if err != nil {
			return errors.New("spiffe: bundle JWK must be an object")
		}
		use := jwtString(obj["use"])
		if use != bundleJWTUse && use != bundleX509Use {
			continue
		}
		kty := jwtString(obj["kty"])
		supported, err := supportedBundleJWK(obj, use, kty)
		if err != nil {
			return err
		}
		if !supported {
			continue
		}
		if err := b.addAuthority(obj, use, kty, kids); err != nil {
			return err
		}
	}
	// If every entry was ignored, the empty bundle still represents revocation.
	x509s := b.bundle.X509Authorities
	slices.SortFunc(x509s, func(a, b *x509.Certificate) int { return bytes.Compare(a.Raw, b.Raw) })
	b.bundle.X509Authorities = slices.CompactFunc(x509s, (*x509.Certificate).Equal)
	slices.SortFunc(b.bundle.JWTAuthorities, func(a, b authn.PublicKey) int { return strings.Compare(a.KeyID, b.KeyID) })
	return nil
}

func supportedBundleJWK(obj map[string]json.RawMessage, use, kty string) (bool, error) {
	switch kty {
	case "":
		return false, errors.New("spiffe: bundle JWK requires a key type")
	case "oct":
		return false, errors.New("spiffe: symmetric keys are not bundle authorities")
	case bundleRSA:
		return true, nil
	case bundleEC:
		return supportedBundleCurve(obj, kty)
	case bundleOKP:
		if use == bundleX509Use {
			return supportedBundleCurve(obj, kty)
		}
	}
	return false, nil
}

func supportedBundleCurve(obj map[string]json.RawMessage, kty string) (bool, error) {
	raw, present := obj[jwk.ECDSACrvKey]
	if !present {
		// Minimal X.509 entries derive their curve from the certificate.
		return true, nil
	}
	curve := jwtString(raw)
	if curve == "" {
		return false, errors.New("spiffe: invalid bundle JWK curve")
	}
	if kty == bundleOKP {
		return curve == bundleEd25519, nil
	}
	return supportedBundleECCurve(curve), nil
}

func supportedBundleECCurve(curve string) bool {
	return curve == "P-256" || curve == "P-384" || curve == "P-521"
}

func (b *parsedBundle) addAuthority(obj map[string]json.RawMessage, use, kty string, kids map[string]struct{}) error {
	for _, param := range [...]string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"} {
		if _, present := obj[param]; present {
			return errors.New("spiffe: private key parameter in bundle JWK")
		}
	}
	if use == bundleX509Use {
		cert, err := parseBundleCert(obj, kty)
		if cert != nil {
			b.bundle.X509Authorities = append(b.bundle.X509Authorities, cert)
		}
		return err
	}
	key, err := parseBundleJWTKey(obj, kty)
	if err != nil {
		return err
	}
	if _, duplicate := kids[key.KeyID]; duplicate {
		return errors.New("spiffe: duplicate JWT authority key ID")
	}
	kids[key.KeyID] = struct{}{}
	b.bundle.JWTAuthorities = append(b.bundle.JWTAuthorities, key)
	return nil
}

func parseBundleJWTKey(obj map[string]json.RawMessage, kty string) (authn.PublicKey, error) {
	kid := jwtString(obj["kid"])
	if kid == "" {
		return authn.PublicKey{}, errors.New("spiffe: JWT authority requires a key ID")
	}
	if raw, present := obj["key_ops"]; present {
		ops, ok := bundleStringArray(raw)
		if !ok || !slices.Contains(ops, string(jwk.KeyOpVerify)) {
			return authn.PublicKey{}, errors.New("spiffe: invalid JWT authority key operations")
		}
	}
	var alg string
	if raw, present := obj["alg"]; present {
		alg = jwtString(raw)
		if alg == "" {
			return authn.PublicKey{}, errors.New("spiffe: invalid JWT authority algorithm")
		}
	}
	key, err := exportBundleKey(obj, kty)
	if err != nil {
		return authn.PublicKey{}, err
	}
	if rsaKey, ok := key.(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
		return authn.PublicKey{}, errBundlePublicKey
	}
	return authn.PublicKey{KeyID: kid, Key: key, Alg: alg}, nil
}

func bundleStringArray(raw json.RawMessage) ([]string, bool) {
	var values []*string
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return nil, false
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == nil {
			return nil, false
		}
		out = append(out, *value)
	}
	return out, true
}

// firstBundleChainElement returns the first x5c element and whether the
// array was non-empty. X.509-SVID §6.2: only the first certificate is an authority; the rest
// of the chain is ignored without inspection.
func firstBundleChainElement(raw json.RawMessage) (string, bool, error) {
	var chain []json.RawMessage
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &chain) != nil {
		return "", false, errors.New("spiffe: bundle certificate chain must be an array of strings")
	}
	if len(chain) == 0 {
		return "", false, nil
	}
	var first string
	if head := bytes.TrimSpace(chain[0]); len(head) == 0 || head[0] != '"' || json.Unmarshal(head, &first) != nil {
		return "", false, errors.New("spiffe: bundle certificate chain must start with a string")
	}
	return first, true, nil
}

func parseBundleCert(obj map[string]json.RawMessage, kty string) (*x509.Certificate, error) {
	raw, present := obj["x5c"]
	if !present {
		return nil, nil
	}
	first, ok, err := firstBundleChainElement(raw)
	if err != nil || !ok {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(first)
	if err != nil {
		return nil, errors.New("spiffe: invalid bundle certificate encoding")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("spiffe: invalid bundle certificate")
	}
	for _, param := range bundleKeyParams {
		if _, present := obj[param]; present {
			key, err := exportBundleKey(obj, kty)
			if err != nil {
				return nil, err
			}
			if !equalBundleKey(key, cert.PublicKey) {
				return nil, errors.New("spiffe: bundle JWK does not match certificate public key")
			}
			return requireBundleCA(cert)
		}
	}
	cert, err = parseMinimalBundleCert(cert, kty)
	if cert == nil || err != nil {
		return nil, err // Unsupported entries are ignored before the CA check.
	}
	return requireBundleCA(cert)
}

// requireBundleCA rejects non-CA authorities. The verifier ignores non-CA
// roots, and silently ignoring the entry could turn a leaf-only bundle into an
// effectively empty one, which revokes the trust domain.
func requireBundleCA(cert *x509.Certificate) (*x509.Certificate, error) {
	if !cert.IsCA {
		return nil, errors.New("spiffe: bundle X.509 authority is not a CA certificate")
	}
	return cert, nil
}

// A minimal JWK has no coordinates to compare against the certificate, but
// its declared key type must still match the certificate's public key.
func parseMinimalBundleCert(cert *x509.Certificate, kty string) (*x509.Certificate, error) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if kty == bundleRSA {
			return cert, nil
		}
	case *ecdsa.PublicKey:
		if kty == bundleEC {
			if !supportedBundleECCurve(key.Curve.Params().Name) {
				return nil, nil
			}
			return cert, nil
		}
	case ed25519.PublicKey:
		if kty == bundleOKP {
			return cert, nil
		}
	}
	return nil, errors.New("spiffe: bundle JWK key type does not match certificate public key")
}

func exportBundleKey(obj map[string]json.RawMessage, kty string) (crypto.PublicKey, error) {
	// Do not pass SPIFFE metadata (including use, alg and x5c) to jwx.
	raw, err := bundlePublicJWK(obj, kty)
	if err != nil {
		return nil, err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, errBundlePublicKey
	}
	switch kty {
	case bundleRSA:
		return exportBundleRSA(key)
	case bundleEC:
		pub, err := jwk.Export[*ecdsa.PublicKey](key)
		if err != nil {
			return nil, errBundlePublicKey
		}
		if _, err := pub.ECDH(); err != nil {
			return nil, errBundlePublicKey
		}
		return pub, nil
	case bundleOKP:
		pub, err := jwk.Export[ed25519.PublicKey](key)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, errBundlePublicKey
		}
		return pub, nil
	default:
		return nil, errBundlePublicKey
	}
}

func bundlePublicJWK(obj map[string]json.RawMessage, kty string) ([]byte, error) {
	var params []string
	switch kty {
	case bundleRSA:
		params = []string{"n", "e"}
	case bundleEC:
		params = []string{jwk.ECDSACrvKey, "x", "y"}
	case bundleOKP:
		params = []string{jwk.ECDSACrvKey, "x"}
	}
	public := map[string]json.RawMessage{"kty": obj["kty"]}
	for _, param := range bundleKeyParams {
		raw, present := obj[param]
		if !slices.Contains(params, param) {
			if present {
				return nil, errBundlePublicKey
			}
			continue
		}
		if !validBundleKeyParam(param, jwtString(raw)) {
			return nil, errBundlePublicKey
		}
		public[param] = raw
	}
	raw, err := json.Marshal(public)
	if err != nil {
		return nil, errBundlePublicKey
	}
	return raw, nil
}

func validBundleKeyParam(param, value string) bool {
	if param == jwk.ECDSACrvKey {
		return value != ""
	}
	if strings.ContainsAny(value, "\r\n") {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) == 0 {
		return false
	}
	// Bound the exponent before jwx converts it to an int.
	return param != "e" || len(decoded) <= 4
}

func exportBundleRSA(key jwk.Key) (*rsa.PublicKey, error) {
	pub, err := jwk.Export[*rsa.PublicKey](key)
	if err != nil || pub.N.Sign() <= 0 || pub.N.Bit(0) == 0 ||
		pub.E < 3 || pub.E > math.MaxInt32 || pub.E%2 == 0 {
		return nil, errBundlePublicKey
	}
	return pub, nil
}

// equal compares canonical authority material only. Sequence is checked by the
// caller.
func (b parsedBundle) equal(other parsedBundle) bool {
	return slices.EqualFunc(b.bundle.X509Authorities, other.bundle.X509Authorities, (*x509.Certificate).Equal) &&
		slices.EqualFunc(b.bundle.JWTAuthorities, other.bundle.JWTAuthorities, func(a, b authn.PublicKey) bool {
			return a.KeyID == b.KeyID && a.Alg == b.Alg && equalBundleKey(a.Key, b.Key)
		})
}

func equalBundleKey(a, b crypto.PublicKey) bool {
	key, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(b)
}
