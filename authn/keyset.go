// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// ParseKeySet parses a JWKS document (RFC 7517 §5) into the public verification
// keys a [KeyProvider] returns, applying the same acceptance rules this package
// uses for fetched JWKS documents.
//
// Only public keys usable with this package's allowed signature algorithms are
// returned: RSA keys with a modulus of at least 2048 bits, ECDSA keys on P-256,
// P-384, or P-521, and Ed25519 OKP keys. Keys with a "use" other than "sig",
// a "key_ops" without "verify", a declared "alg" outside [DefaultAlgs] or
// inconsistent with the key type or curve, private keys, symmetric keys,
// unsupported key types or curves, and unparseable entries are skipped without
// failing the rest of the set.
//
// Keys are returned in document order. Keys without a "kid" are kept with an
// empty KeyID, and multiple keys sharing the same "kid" are all kept. Two
// key-selection differences remain relative to fetched JWKS because ParseKeySet
// returns a filtered [KeyProvider] slice rather than the raw JWK Set:
//
//   - [KeyProvider] selection tries exact kid matches first and then treats an
//     empty KeyID as a wildcard matching any token by default (unless
//     [Config.UnknownKIDFallback] is set, which restricts the primary pass to
//     exact kid matches), whereas fetched JWKS requires an exact kid match
//     whenever a token carries a non-empty kid.
//   - Because ineligible keys are omitted from the returned slice, a token
//     carrying a kid that belonged exclusively to a discarded key is treated as
//     an unknown kid rather than [ReasonKeyUnsupported]; with
//     [Config.UnknownKIDFallback] enabled, another eligible key in the slice
//     can still verify the token, whereas fetched JWKS stops at
//     [ReasonKeyUnsupported] on the ineligible exact match.
//
// ParseKeySet returns an ordinary error (not an *Error) if doc exceeds the
// 1 MiB response-body limit, is not a JSON object with a "keys" array, cannot
// be parsed as a JWK Set, or yields no usable verification keys.
func ParseKeySet(doc []byte) ([]PublicKey, error) {
	if len(doc) > maxResponseBody {
		return nil, fmt.Errorf("authn: JWKS document exceeds %d byte limit", maxResponseBody)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(doc, &envelope); err != nil {
		return nil, fmt.Errorf("authn: invalid JWKS JSON: %w", err)
	}
	if envelope == nil {
		return nil, errors.New("authn: JWKS document must be a JSON object")
	}
	rawKeysField, hasKeys := envelope[jwkKeysMember]
	if !hasKeys {
		return nil, errors.New(`authn: JWKS document missing "keys" array`)
	}
	// envelope unmarshaling already verified valid JSON; check the array token
	// directly without materializing elements before jwk.Parse enforces its key
	// count cap.
	if trimmed := bytes.TrimSpace(rawKeysField); len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New(`authn: JWKS "keys" member must be a JSON array`)
	}

	set, err := jwk.Parse(doc,
		jwk.WithStrictKeySetParsing(false),
		jwk.WithRejectDuplicateKID(false),
	)
	if err != nil {
		return nil, fmt.Errorf("authn: failed to parse JWKS: %w", err)
	}

	out := make([]PublicKey, 0, set.Len())
	for i := range set.Len() {
		key, ok := set.Key(i)
		if !ok {
			continue
		}
		if pk, ok := publicKeyFromJWK(key); ok {
			out = append(out, pk)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("authn: JWKS contains no usable verification keys")
	}
	return out, nil
}

// publicKeyFromJWK converts one parsed JWK into a PublicKey if it passes the
// same eligibility rules candidateKeys applies to fetched JWKS keys.
func publicKeyFromJWK(key jwk.Key) (PublicKey, bool) {
	if jwk.IsUnsupportedKey(key) {
		return PublicKey{}, false
	}

	var declaredAlg string
	if keyAlg, hasAlg := key.Algorithm(); hasAlg {
		declaredAlg = keyAlg.String()
		if !slices.Contains(allowedAlgs, declaredAlg) {
			return PublicKey{}, false
		}
	}

	alg := declaredAlg
	if alg == "" {
		alg = probeAlgForJWK(key)
		if alg == "" {
			return PublicKey{}, false
		}
	}

	raw, rej := keyEligible(key, alg)
	if rej != rejectNone {
		return PublicKey{}, false
	}
	kid, _ := key.KeyID()
	return PublicKey{
		KeyID: kid,
		Alg:   declaredAlg,
		Key:   raw,
	}, true
}

// jwkKeysMember is the RFC 7517 §5 JWK Set member name.
const jwkKeysMember = "keys"

// probeAlgForJWK returns a representative allowed algorithm for an untagged JWK
// so keyEligible can check its use, key_ops, type, curve, exportability, and
// strength using the same path as fetched JWKS keys.
func probeAlgForJWK(key jwk.Key) string {
	switch key.KeyType() {
	case jwa.RSA():
		return algRS256
	case jwa.EC():
		ec, ok := key.(jwk.ECDSAPublicKey)
		if !ok {
			return ""
		}
		crv, has := ec.Crv()
		if !has {
			return ""
		}
		switch crv {
		case jwa.P256():
			return algES256
		case jwa.P384():
			return algES384
		case jwa.P521():
			return algES512
		default:
			return ""
		}
	case jwa.OKP():
		return algEdDSA
	default:
		return ""
	}
}
