// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// Code is the OAuth2 error code, safe to send to a client.
//
// It corresponds to the "error" parameter defined in RFC 6750 Section 3.1 and
// carries the coarse response semantics (the HTTP status is implied by the
// value).
type Code string

const (
	// CodeInvalidRequest is the OAuth2 "invalid_request" code (HTTP 400).
	CodeInvalidRequest Code = "invalid_request" // 400
	// CodeInvalidToken is the OAuth2 "invalid_token" code (HTTP 401).
	CodeInvalidToken Code = "invalid_token" // 401
	// CodeUnavailable indicates key material could not be reached and maps to
	// HTTP 503. It is distinct from an invalid token: the verifier could not
	// make a determination because its inputs (e.g. the JWKS endpoint) were
	// unreachable.
	//
	// Unlike CodeInvalidRequest and CodeInvalidToken, CodeUnavailable is NOT a
	// registered RFC 6750 §3.1 error value (that section defines exactly
	// invalid_request, invalid_token, insufficient_scope). It is an internal
	// discriminator: map it to a plain HTTP 503 and do not emit it as an
	// OAuth2 error= parameter.
	CodeUnavailable Code = "unavailable" // 503 — key material unreachable
	// CodeInsufficientScope is the OAuth2 "insufficient_scope" code (HTTP 403).
	// Validate never returns it; Principal.RequireScopes and
	// InsufficientScopeError return it.
	CodeInsufficientScope Code = "insufficient_scope" // 403
)

// HTTPStatus returns the HTTP status for a Code; an unknown Code maps to 401.
//
// It maps by Code alone, so it cannot tell missing credentials (which RFC 6750
// §3.1 answers with 401) from a malformed request (400): both are
// CodeInvalidRequest. For an *Error use (*Error).HTTPStatus instead.
func (c Code) HTTPStatus() int {
	switch c {
	case CodeInvalidRequest:
		return http.StatusBadRequest
	case CodeInsufficientScope:
		return http.StatusForbidden
	case CodeUnavailable:
		return http.StatusServiceUnavailable
	case CodeInvalidToken:
		return http.StatusUnauthorized
	default:
		return http.StatusUnauthorized
	}
}

// defaultRetryAfter is the Retry-After hint for a CodeUnavailable error that
// carries none.
const defaultRetryAfter = 5 * time.Second

// Reason is a finer-grained, client-safe failure cause.
//
// Reason refines a Code without leaking sensitive detail. Both Code and Reason
// are safe to transmit to a client; the human-readable detail in Error is not.
type Reason string

const (
	// ReasonMissingHeader indicates no Authorization header was present in the
	// request.
	ReasonMissingHeader Reason = "missing_header"
	// ReasonUnsupportedScheme indicates the Authorization header uses a scheme
	// other than Bearer. It is treated as missing credentials (RFC 6750 §3.1):
	// see (*Error).MissingCredentials.
	ReasonUnsupportedScheme Reason = "unsupported_scheme"
	// ReasonMalformed indicates the token could not be parsed as a
	// structurally valid JWT. From Validate, this pairs with CodeInvalidToken
	// and means the token may be an opaque token worth validating via RFC
	// 7662 introspection — use PossiblyOpaque to ask that, rather than
	// comparing Code and Reason by hand; the Reason taxonomy may grow.
	//
	// The opaque-token meaning does not hold for a token that is a JWT but
	// fails strict JSON decoding (repeated member names, invalid UTF-8, lone
	// surrogates). That token is still ReasonMalformed, and PossiblyOpaque
	// reports false for it.
	//
	// That opaque-token meaning applies ONLY to Validate. ParseBearer also
	// returns ReasonMalformed, but with Code == CodeInvalidRequest (400): a
	// malformed Authorization header is a broken request, not a
	// possibly-opaque token. PossiblyOpaque already accounts for this split.
	ReasonMalformed Reason = "malformed"
	// ReasonUnsupportedAlg indicates the "alg" header is missing, none, or
	// not in the configured allow-list.
	ReasonUnsupportedAlg Reason = "unsupported_alg"
	// ReasonCriticalHeader indicates a "crit" header listed a header the
	// verifier does not understand or a protected header was malformed.
	ReasonCriticalHeader Reason = "critical_header"
	// ReasonUnknownKID indicates the "kid" in the token header does not
	// match any currently known key.
	ReasonUnknownKID Reason = "unknown_kid"
	// ReasonSignature indicates the signature did not verify against the
	// selected key. For an X.509-SVID it covers any chain or leaf-profile
	// failure: no chain to a bundle authority, a weak RSA key, a CA or
	// signing leaf, or a missing required extension or key usage.
	ReasonSignature Reason = "signature"
	// ReasonExpired indicates the "exp" claim has passed, or that a
	// certificate in an X.509-SVID chain is past its NotAfter.
	ReasonExpired Reason = "expired"
	// ReasonExpirationMissing indicates the "exp" claim is absent. It is
	// distinct from ReasonExpired (whose contract is "exp has passed"): the
	// parser is configured with WithExpirationRequired, so a missing exp is
	// a missing-claim failure, not a lifetime-expired one.
	ReasonExpirationMissing Reason = "expiration_missing"
	// ReasonNotYetValid indicates the "nbf" claim is in the future, or that
	// a certificate in an X.509-SVID chain is before its NotBefore.
	ReasonNotYetValid Reason = "not_yet_valid"
	// ReasonIssuedInFuture indicates the "iat" claim is in the future
	// beyond the configured clock skew.
	ReasonIssuedInFuture Reason = "issued_in_future"
	// ReasonLifetime indicates the token's lifetime exceeds a configured
	// bound: the total lifetime (exp - iat), the remaining lifetime (exp - now),
	// or an exp too large to represent.
	ReasonLifetime Reason = "lifetime"
	// ReasonIssuer indicates the "iss" claim is missing or not in the
	// trusted set.
	ReasonIssuer Reason = "issuer"
	// ReasonAudience indicates the "aud" claim is missing, has the wrong
	// type, or none of its values match a configured audience.
	ReasonAudience Reason = "audience"
	// ReasonMissingClaim indicates a required claim is absent but could not
	// be identified as iss/aud/exp (e.g. a future required claim added by a
	// custom parser option). It is deliberately NOT ReasonMalformed so it
	// does not trigger the introspection fallback.
	ReasonMissingClaim Reason = "missing_claim"
	// ReasonSubject indicates the "sub" claim is missing, empty, invalid, or
	// rejected by policy (including when Config.SubjectFallbackClaims is set
	// and no configured fallback claim yields a subject).
	ReasonSubject Reason = "subject"
	// ReasonKeysUnavailable indicates the key material source (e.g. JWKS
	// endpoint) could not be fetched; paired with CodeUnavailable.
	ReasonKeysUnavailable Reason = "keys_unavailable"
	// ReasonKeyUnsupported indicates a key matching the token WAS found, but is
	// not usable to verify it — a sub-2048-bit RSA modulus, a `use` that is not
	// `sig`, `key_ops` without `verify`, a declared `alg` that disagrees with the
	// token, or a key type/curve inconsistent with the token's alg.
	//
	// It is distinct from ReasonUnknownKID on purpose, and the distinction is
	// operational rather than cosmetic: unknown_kid says "rotate or re-check the
	// kid", while this says "the key is right there and your configuration or
	// key material is the problem". Reporting the former for the latter sends an
	// operator hunting the wrong fault. The specific cause is in the log-only
	// detail, never on the wire.
	ReasonKeyUnsupported Reason = "key_unsupported"
	// ReasonKeysStale indicates previously available key material is no longer
	// trusted under the applicable freshness policy; paired with
	// CodeUnavailable. For fetched JWKS, the cached keys are older than
	// Config.MaxJWKSStaleness and a fresh fetch did not succeed. A KeyProvider
	// may also report it under its own freshness policy.
	//
	// It is distinct from ReasonKeysUnavailable on purpose: keys_unavailable
	// means the verifier never had usable key material, while keys_stale means
	// it has some and is deliberately refusing to keep trusting it. For an
	// operator those point at the same root cause (the issuer is unreachable)
	// but different urgency — a revocation may already have been published.
	ReasonKeysStale Reason = "keys_stale"
	// ReasonTokenType indicates the "typ" header does not match any entry in
	// Config.AcceptedTokenTypes (e.g. an ID token presented as an access token),
	// or is present but not a string. A missing "typ" is refused only when
	// AcceptedTokenTypes is non-empty and Config.AllowMissingTokenType is false;
	// a present but empty "typ" is not missing.
	ReasonTokenType Reason = "token_type"
	// ReasonInvalidClaims indicates the token parsed as a structurally valid
	// JWT but its claim set was rejected by golang-jwt for a reason this
	// package does not otherwise enumerate (e.g. a claim with the wrong JSON
	// type, such as a numeric iss). It is deliberately NOT ReasonMalformed:
	// that pair is the load-bearing introspection-fallback trigger (see
	// Error), and a token that parsed as a JWT is not an opaque token worth
	// introspecting, no matter which claim check subsequently failed it.
	ReasonInvalidClaims Reason = "invalid_claims"
	// ReasonTokenKind indicates the token is not an access token for this
	// endpoint: its `typ` is on the default deny list or Config.DeniedTokenTypes,
	// or it carries a `cnf` claim and Config.AllowCNF is not set.
	ReasonTokenKind Reason = "token_kind"
	// ReasonCheck indicates a Check rejected the token, returned an error or
	// panicked.
	ReasonCheck Reason = "check"
	// ReasonUnknownIssuer indicates a TrustSet has no trust for the token's
	// `iss` claim, or the token carries no string `iss`. No key was tried.
	ReasonUnknownIssuer Reason = "unknown_issuer"
	// ReasonUnknownTrustDomain indicates that a SPIFFE verifier did not claim
	// the credential's trust domain. No key was tried; another verifier may try it.
	ReasonUnknownTrustDomain Reason = "unknown_trust_domain"
	// ReasonTrustStale indicates the trust that would verify the token (a
	// TrustSet trust for its issuer, or a SPIFFE trust for its trust domain) is
	// past its NotAfter; paired with CodeUnavailable.
	ReasonTrustStale Reason = "trust_stale"
	// ReasonScope indicates the token is valid but lacks a required scope;
	// paired with CodeInsufficientScope.
	ReasonScope Reason = "scope"
)

// Error is the only error type Validate and ParseBearer return.
//
// Log-vs-wire split:
//
// Code and Reason are both client-safe, but not equally wire-safe.
// CodeInvalidRequest and CodeInvalidToken are registered RFC 6750 §3.1 error
// values and may be surfaced on the wire verbatim (e.g. in the
// WWW-Authenticate / error response body). CodeUnavailable is not registered
// and must map to a plain HTTP 503 instead (see its doc comment). Error() is
// NOT safe to send to a client — it includes wrapped detail that can carry
// key ids, JWKS URLs, issuer-mismatch specifics, and underlying transport
// errors. Log Error(); send Code/Reason.
//
// As a special case, a Validate failure with Code == CodeInvalidToken &&
// Reason == ReasonMalformed means the token could not be parsed as a JWT at
// all, and so may be an opaque token worth validating via RFC 7662
// introspection — ToolHive layers that introspection above Validate. That
// pair is necessary but not sufficient: a JWT that fails strict JSON decoding
// is also CodeInvalidToken + ReasonMalformed, and is not possibly opaque.
// PossiblyOpaque is the only reliable test, and it is the stable API: the
// Reason taxonomy may grow. The contract is specific to Validate: ParseBearer
// reports a malformed header as CodeInvalidRequest + ReasonMalformed (400,
// broken request), which PossiblyOpaque correctly reports as false.
type Error struct {
	// Code is the coarse, client-safe OAuth2 error code.
	Code Code
	// Reason is the finer-grained, client-safe failure cause.
	Reason Reason
	// err is the unexported wrapped detail; never sent to a client.
	err error
	// retryAfter is the Retry-After hint; zero means defaultRetryAfter.
	retryAfter time.Duration
	// scopes are the scopes a CodeInsufficientScope error requires.
	scopes []string
	// notOpaque is set when the token is a JWT (three segments, strict
	// base64url, JSON that encoding/json accepts) that fails strict JSON
	// decoding; PossiblyOpaque reports false for it.
	notOpaque bool
}

// RetryAfter returns how long a client should wait before retrying. It is
// positive only for CodeUnavailable.
func (e *Error) RetryAfter() time.Duration {
	if e == nil || e.Code != CodeUnavailable {
		return 0
	}
	if e.retryAfter > 0 {
		return e.retryAfter
	}
	return defaultRetryAfter
}

// MissingCredentials reports whether the request carried no usable
// credentials: Reason is ReasonMissingHeader or ReasonUnsupportedScheme. Answer
// with 401 and a bare "WWW-Authenticate: Bearer" challenge, with no error,
// error_description or scope parameter (RFC 6750 §3.1). A nil *Error reports
// false.
func (e *Error) MissingCredentials() bool {
	if e == nil {
		return false
	}
	return e.Reason == ReasonMissingHeader || e.Reason == ReasonUnsupportedScheme
}

// HTTPStatus returns the HTTP status to answer with: 401 when
// MissingCredentials, otherwise Code.HTTPStatus. A nil *Error returns 401, as
// does an unknown Code. Prefer this over Code.HTTPStatus.
func (e *Error) HTTPStatus() int {
	if e == nil || e.MissingCredentials() {
		return http.StatusUnauthorized
	}
	return e.Code.HTTPStatus()
}

// RequiredScopes returns the scopes a CodeInsufficientScope error requires, or
// nil for other codes.
func (e *Error) RequiredScopes() []string {
	if e == nil || e.Code != CodeInsufficientScope {
		return nil
	}
	return slices.Clone(e.scopes)
}

// InsufficientScopeError returns an *Error with [CodeInsufficientScope] (HTTP
// 403) and [ReasonScope], carrying a copy of scopes for [Error.RequiredScopes]
// and [Challenge.Header].
//
// Use it when scope requirements are checked outside [Principal.RequireScopes].
// Calling it with no scopes returns an *Error whose RequiredScopes is nil, so
// [Challenge.Header] omits the scope parameter.
func InsufficientScopeError(scopes ...string) *Error {
	cloned := slices.Clone(scopes)
	if len(cloned) == 0 {
		cloned = nil
	}
	err := errors.New("token lacks required scope")
	if len(cloned) > 0 {
		err = fmt.Errorf("token lacks required scope(s) %q", cloned)
	}
	return &Error{
		Code:   CodeInsufficientScope,
		Reason: ReasonScope,
		err:    err,
		scopes: cloned,
	}
}

// Error returns a human-readable message that combines the Reason with the
// wrapped detail. The output is intended for server-side logs and is NOT safe
// to send to a client; it may contain key ids, JWKS URLs, or issuer-mismatch
// specifics. It is always distinct from string(Reason) when err is non-nil and
// carries the wrapped detail via fmt's %v.
func (e *Error) Error() string {
	if e == nil {
		return "authn: <nil>"
	}
	if e.err != nil {
		return fmt.Sprintf("authn: %s: %v", e.Reason, e.err)
	}
	return fmt.Sprintf("authn: %s", e.Reason)
}

// Unwrap returns the wrapped detail error (may be nil). This enables
// errors.Is and errors.As to traverse the wrapped chain. A nil Unwrap result
// simply terminates the chain for that branch.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// PossiblyOpaque reports whether err indicates the token could not be parsed
// as a JWT at all, and so may be an opaque token worth validating via RFC 7662
// introspection.
//
// It is true only for a Validate failure (Code == CodeInvalidToken) with
// Reason == ReasonMalformed; ParseBearer's CodeInvalidRequest failures are a
// broken request, not a possibly-opaque token, and report false. A nil err
// also reports false.
//
// A token whose segments are a JWT, but whose header or payload repeats a
// member name, contains invalid UTF-8 or has a lone surrogate escape, is
// ReasonMalformed yet reports false. A JWT is not an opaque token:
// introspecting it would let the issuer's own parser settle which repeated
// value it meant.
//
// Verified parity note: a token that is three base64url segments whose header
// decodes to JSON without an "alg" member yields ReasonUnsupportedAlg, not
// ReasonMalformed, so PossiblyOpaque reports false for it. That matches
// ToolHive's existing behavior: ToolHive keys its fallback on
// jwt.ErrTokenMalformed, while golang-jwt reports a missing alg as
// jwt.ErrTokenUnverifiable. Neither implementation introspects that shape.
func PossiblyOpaque(err error) bool {
	var authnErr *Error
	if !errors.As(err, &authnErr) {
		return false
	}
	if authnErr.notOpaque {
		return false
	}
	return authnErr.Code == CodeInvalidToken && authnErr.Reason == ReasonMalformed
}
