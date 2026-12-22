// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"math"
	"strings"
)

// KeyProvider supplies verification keys in-process, without an HTTP JWKS
// fetch.
//
// It exists for an EMBEDDED issuer — an authorization server running inside the
// same process or pod as the resource server. Two things make an HTTP fetch
// unworkable in that topology, and a provider solves both:
//
//   - Startup ordering. The embedded issuer's JWKS route is typically mounted on
//     the same listener that serves the resource server, so at the moment the
//     Validator is constructed that listener does not exist yet and a fetch
//     connection-refuses.
//   - Reachability. The issuer's advertised URL may be an external-facing
//     address that is not routable from inside the cluster, so OIDC discovery
//     against it can fail permanently rather than transiently.
//
// Configuring a KeyProvider therefore also relaxes construction: see the
// Config.KeyProvider docs for exactly what becomes non-fatal.
//
// Implementations must be safe for concurrent use: PublicKeys is called on the
// request path, once per token whose kid is not already resolved.
type KeyProvider interface {
	// PublicKeys returns the currently valid verification keys. It is called
	// per validation, so an implementation that computes or reads keys should
	// cache them itself; this package deliberately does not, so that key
	// rotation inside the provider takes effect immediately. An error is
	// reported as CodeUnavailable with ReasonKeysUnavailable. To report
	// ReasonKeysStale instead, return (or wrap) an *Error with CodeUnavailable
	// and that reason; other reasons are normalized to ReasonKeysUnavailable.
	PublicKeys(ctx context.Context) ([]PublicKey, error)
}

// PublicKey is one verification key offered by a KeyProvider.
type PublicKey struct {
	// KeyID is the JWK kid this key answers to. By default an empty KeyID
	// matches any token, since an embedded issuer with a single key commonly
	// omits it. With [Config.UnknownKIDFallback] (requires ProviderOnly), an
	// empty KeyID is not an exact match: it is eligible for kid-less tokens
	// and provider fallback.
	KeyID string

	// Alg optionally restricts the key to a single JWA algorithm (e.g.
	// "RS256"). When empty the key is eligible for any allow-listed algorithm
	// its type supports, subject to the same kty/curve backstop applied to
	// JWKS keys.
	Alg string

	// Key is the public key itself: *rsa.PublicKey, *ecdsa.PublicKey or
	// ed25519.PublicKey (for EdDSA). Any other type is
	// rejected.
	Key crypto.PublicKey
}

// providerCandidates resolves the provider keys eligible to verify a token with
// the given (possibly empty) kid and algorithm, in the same shape
// candidateKeys returns for a JWKS.
//
// Eligibility mirrors the JWKS path deliberately: a key whose declared Alg
// disagrees with the token, or whose Go type is inconsistent with the token's
// alg family, is skipped rather than handed to the verifier. Without the type
// backstop an ECDSA key could be offered to an RS256 verification path.
func providerCandidates(keys []PublicKey, kid, alg string) ([]crypto.PublicKey, keyRejection) {
	return selectProviderCandidates(keys, kid, alg, maxKeyCandidates, false)
}

// selectProviderCandidates filters by kid and algorithm, stopping at limit
// eligible keys. With no kid it considers all keys, as on the JWKS path. When
// kid is non-empty and exactKID is false, exact kid matches are collected ahead
// of empty-KeyID wildcard keys so leading kid-less keys cannot push an exact
// match past limit.
func selectProviderCandidates(keys []PublicKey, kid, alg string, limit int, exactKID bool) ([]crypto.PublicKey, keyRejection) {
	var out []crypto.PublicKey
	// why mirrors candidateKeys: the cause for a key that matched the kid filter
	// but was then found ineligible, so an empty set stays diagnosable.
	why := rejectNone

	collect := func(match func(string) bool) {
		for _, pk := range keys {
			if len(out) == limit {
				return
			}
			if !match(pk.KeyID) {
				continue
			}
			if r := providerKeyRejection(pk, alg); r != rejectNone {
				if why == rejectNone {
					why = r
				}
				continue
			}
			out = append(out, pk.Key)
		}
	}

	switch {
	case kid == "":
		collect(func(string) bool { return true })
	case exactKID:
		collect(func(keyID string) bool { return keyID == kid })
	default:
		collect(func(keyID string) bool { return keyID == kid })
		if len(out) < limit {
			collect(func(keyID string) bool { return keyID == "" })
		}
	}

	if len(out) > 0 {
		return out, rejectNone
	}
	return out, why
}

func providerKeyRejection(pk PublicKey, alg string) keyRejection {
	if pk.Alg != "" && pk.Alg != alg {
		return rejectDeclaredAlg
	}
	return providerKeyTypeMatchesAlg(pk.Key, alg)
}

// providerKeyTypeMatchesAlg checks the Go key's type, curve and strength. The
// JWKS path applies the same checks after export.
func providerKeyTypeMatchesAlg(key crypto.PublicKey, alg string) keyRejection {
	switch {
	case alg == algEdDSA:
		return checkEd25519PublicKey(key)
	case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"):
		return checkRSAPublicKey(key)
	case strings.HasPrefix(alg, "ES"):
		return checkECDSAPublicKey(key, alg)
	default:
		// Unreachable via Validate: the alg gate admits only the allow-listed algs.
		return rejectKeyType
	}
}

func checkEd25519PublicKey(key crypto.PublicKey) keyRejection {
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return rejectKeyType
	}
	if len(pub) != ed25519.PublicKeySize {
		return rejectExport
	}
	return rejectNone
}

func checkRSAPublicKey(key crypto.PublicKey) keyRejection {
	pub, ok := key.(*rsa.PublicKey)
	// Guard the dereferences: a nil pointer or nil modulus panics in
	// big.Int.BitLen, and PublicKeys is called per validation, so a buggy
	// provider would crash the request path rather than fail a token.
	if !ok || pub == nil {
		return rejectKeyType
	}
	if pub.N == nil || pub.N.Sign() <= 0 || pub.N.Bit(0) == 0 ||
		pub.E < 3 || pub.E > math.MaxInt32 || pub.E%2 == 0 {
		return rejectExport
	}
	// Same RFC 7518 §3.3 strength floor as the JWKS path: an in-process key
	// source is trusted, but not trusted to be correctly configured.
	if pub.N.BitLen() < minRSAKeyBits {
		return rejectWeakRSA
	}
	return rejectNone
}

func checkECDSAPublicKey(key crypto.PublicKey, alg string) keyRejection {
	pub, ok := key.(*ecdsa.PublicKey)
	// Guard against a nil pointer or a nil/unset Curve before calling
	// Params(), which would otherwise panic on the nil interface method call.
	if !ok || pub == nil {
		return rejectKeyType
	}
	if pub.Curve == nil {
		return rejectExport
	}
	params := pub.Params()
	if params == nil {
		return rejectExport
	}
	if !curveMatchesAlg(params.Name, alg) {
		return rejectCurve
	}
	return rejectNone
}

// keysFromProvider asks the provider for keys. A provider error is reported
// as CodeUnavailable: the verifier could not make a determination.
func (v *Validator) keysFromProvider(ctx context.Context) ([]PublicKey, error) {
	keys, err := v.cfg.KeyProvider.PublicKeys(ctx)
	if err != nil {
		// Keep a provider's keys_stale reason and retry hint, but always return
		// a fresh *Error that wraps the whole provider error, so errors.Is and
		// errors.As still reach every cause. Any other reason is normalized to
		// keys_unavailable, so a provider cannot turn an outage into a
		// credential failure or a routing signal.
		out := &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: fmt.Errorf("key provider failed: %w", err)}
		var unavailable *Error
		if errors.As(err, &unavailable) && unavailable != nil && unavailable.Code == CodeUnavailable &&
			(unavailable.Reason == ReasonKeysStale || unavailable.Reason == ReasonKeysUnavailable) {
			out.Reason = unavailable.Reason
			out.retryAfter = unavailable.retryAfter
		}
		return nil, out
	}
	return keys, nil
}
