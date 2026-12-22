// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/stacklok/toolhive-core/authn/internal/jwtpeek"
)

const (
	// maxKeyCandidates bounds how many verification keys a single token may
	// attempt (a kid-less token against a large JWKS otherwise turns into a
	// DoS amplifier: every request tries every key). Excess candidates are
	// truncated, never an error.
	maxKeyCandidates = 8

	// maxFallbackKeyCandidates bounds how many eligible keys unknown-kid
	// fallback may try; excess candidates refuse fallback instead of truncating.
	maxFallbackKeyCandidates = 16

	// refreshFloor is the minimum interval between unknown-kid recovery
	// refreshes. A second concurrent caller blocks on refreshMu, then sees a
	// fresh lastRefresh and skips the network fetch.
	refreshFloor = time.Second

	// negativeCacheTTL is how long a "this kid is not in the JWKS" negative
	// entry suppresses a recovery refresh for that kid.
	negativeCacheTTL = 30 * time.Second

	// negativeCacheMaxEntries bounds the negative cache in ENTRY COUNT, not
	// only TTL: TTL alone does not stop an attacker spraying distinct random
	// kids. On overflow the oldest entry is evicted.
	negativeCacheMaxEntries = 128

	// minRSAKeyBits is the smallest accepted RSA modulus. RFC 7518 §3.3 requires
	// at least 2048 bits for every RS*/PS* algorithm, so a shorter key is
	// rejected rather than trusted: it would come from the configured JWKS, but
	// a resource server should not honour key material its own spec forbids.
	minRSAKeyBits = 2048
)

// keyRejection records WHY a key that was otherwise a candidate was filtered
// out. It exists so an empty candidate set can distinguish "no key carries that
// kid" from "the key is present and unusable" — without it, a legacy 1024-bit
// key in the JWKS surfaces as unknown_kid and points the operator at the wrong
// problem entirely.
//
// Values are coarse by design. They name a PROPERTY of the key, never key
// material or JWKS contents, because the string reaches Error(), which is
// documented as log-safe. Key sizes and use/alg declarations are public
// information — a JWKS is a public document — but the bytes are not, and
// nothing here renders them.
type keyRejection uint8

const (
	// rejectNone means the key is eligible.
	rejectNone keyRejection = iota
	rejectKeyUse
	rejectKeyOps
	rejectDeclaredAlg
	rejectKeyType
	rejectCurve
	rejectWeakRSA
	rejectExport
)

// String returns a short, log-safe description of the rejection cause.
func (r keyRejection) String() string {
	switch r {
	case rejectNone:
		return "eligible"
	case rejectKeyUse:
		return `key "use" is not "sig"`
	case rejectKeyOps:
		return `key "key_ops" does not include "verify"`
	case rejectDeclaredAlg:
		return `key declares a different "alg" than the token`
	case rejectKeyType:
		return "key type is not usable with the token's alg"
	case rejectCurve:
		return "key curve does not match the token's alg"
	case rejectWeakRSA:
		return "RSA key is shorter than the 2048-bit minimum (RFC 7518 §3.3)"
	case rejectExport:
		return "key could not be decoded"
	default:
		return "key is unusable"
	}
}

// JWS algorithm names referenced by key-selection and curve checks.
const (
	algRS256 = "RS256"
	algES256 = "ES256"
	algES384 = "ES384"
	algES512 = "ES512"
	algEdDSA = "EdDSA"
)

// claimSub is the standard JWT subject claim name (RFC 7519 §4.1.2).
const claimSub = "sub"

// allowedAlgs is the hardcoded signature-algorithm allowlist. `none` and all
// HMAC algs are excluded (RFC 8725 §3.1/§3.2 — HMAC with a public JWKS is the
// algorithm-confusion attack). EdDSA is verified with Ed25519 keys only, so an
// EdDSA token cannot verify unless the issuer publishes an Ed25519 key.
var allowedAlgs = []string{
	algRS256, "RS384", "RS512",
	"PS256", "PS384", "PS512",
	algES256, algES384, algES512,
	algEdDSA,
}

// DefaultAlgs returns the signature algorithms accepted when Config.Algs is
// empty: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512 and
// EdDSA, in that order. Each call returns a new slice that the caller may
// change, for example to build a narrower Config.Algs:
//
//	cfg.Algs = slices.DeleteFunc(authn.DefaultAlgs(), func(a string) bool {
//		return strings.HasPrefix(a, "PS")
//	})
func DefaultAlgs() []string {
	return slices.Clone(allowedAlgs)
}

// Principal is the verified identity carried by a token. It keeps the verified
// payload (without the JOSE header and signature) for RawClaim, but never carries
// the serialized token or any other credential.
//
// A Principal from Validator.Validate or TrustSet.Verify holds unexported state,
// so it never deep-equals a Principal built as a struct literal, and go-cmp needs
// cmpopts.IgnoreUnexported to compare it. Compare the exported fields instead.
type Principal struct {
	// Issuer is the verified `iss` claim.
	Issuer string
	// Subject is the verified `sub` claim, or the first non-blank string value
	// from Config.SubjectFallbackClaims when `sub` is absent. Guaranteed
	// non-empty.
	Subject string
	// SubjectClaim names the verified top-level claim that supplied Subject
	// ("sub", or the matched entry of Config.SubjectFallbackClaims). It is
	// omitted from JSON when empty (such as on a zero value or an X.509-SVID
	// principal).
	SubjectClaim string `json:",omitzero"`
	// Name is the `name` claim, may be empty.
	Name string
	// Claims is a deep copy of the verified claim set, holding only
	// encoding/json types. It shares no memory with the validator or any Check.
	// Numbers are float64 and lose precision above 2^53; use RawClaim for the
	// exact value.
	Claims map[string]any
	// Scopes are the token's scopes, read from `scope` (else `scp`); nil when
	// absent or malformed.
	// It never includes `roles`: a Microsoft Entra app-only token has `roles` and
	// no `scp`, so its Scopes is nil. Read `roles` from Claims.
	Scopes []string
	// AdmittedAfterExpiry holds the token's effective exp in UTC (whole-second
	// precision, matching normal expiration validation) if it was admitted
	// through [Config.ExpiredTokenAdmission]. It is zero otherwise, including
	// when the token passed within Leeway, and omitted from JSON when zero. A
	// nonzero value means callers must not start new operations, grant new
	// access, or load or exchange upstream credentials for this principal.
	AdmittedAfterExpiry time.Time `json:",omitzero"`
	// Trust identifies the trust that verified the token; zero for a Validator.
	Trust TrustRef
	// Verification reports how the token was verified: the key source, the
	// matched audience and whether the issuer was enforced. It is zero on a
	// Principal not returned by a Validator or TrustSet.
	Verification Verification
	// payload is the verified payload as sent, not a re-encoding.
	payload *verifiedPayload
	method  AuthMethod
}

// Both pointers matter: fmt's error output for verbs such as %s may expand
// the outer pointer, but does not expand the nested pointer to the bytes.
type verifiedPayload struct {
	data *[]byte
}

// ParseBearer extracts the token from an Authorization header value. The
// scheme match is CASE-INSENSITIVE per RFC 7235 §2.1 (this fixes ToolHive's
// case-sensitive match at pkg/auth/utils.go:45-47).
//
// The missing-vs-malformed split lets callers distinguish "no credentials"
// (a bare WWW-Authenticate challenge, RFC 6750 §3.1) from "broken
// credentials" (error="invalid_request", 400): an empty value yields
// ReasonMissingHeader; anything else malformed — not exactly `Bearer
// <token>`, extra whitespace segments, an empty token part, or a token
// longer than maxTokenLength — yields ReasonMalformed. A header whose scheme
// is present but not Bearer (e.g. "Basic ...") yields ReasonUnsupportedScheme,
// which RFC 6750 §3.1 treats as missing credentials; see
// (*Error).MissingCredentials and (*Error).HTTPStatus.
//
// All ParseBearer failures use Code CodeInvalidRequest (400), including
// ReasonMalformed. The ReasonMalformed value here is a malformed *header*, not
// a possibly-opaque token, so unlike Validate's CodeInvalidToken +
// ReasonMalformed it must NOT feed ToolHive's introspection fallback (see
// errors.go).
//
// NO error returned here contains any byte of the header value. Error() is
// documented as log-safe, and a malformed header routinely still carries a live
// credential — "Bearer <token> junk", or a token sent with no scheme at all
// would put a replayable token into the logs (RFC 6750 §5 names token
// disclosure as a primary threat). Errors therefore report only the structural
// category and, where useful, a length.
func ParseBearer(headerValue string) (string, error) {
	if headerValue == "" {
		return "", &Error{Code: CodeInvalidRequest, Reason: ReasonMissingHeader,
			err: errors.New("no Authorization header")}
	}
	// RFC 7235 credentials are `auth-scheme 1*SP token68`: one or more spaces
	// separate the scheme from the credential, and token68 itself has no
	// internal whitespace. Cut at the first space, then trim any additional
	// separator spaces (1*SP, not exactly one).
	scheme, rest, found := strings.Cut(headerValue, " ")
	if !found || scheme == "" {
		return "", &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed,
			err: errors.New("expected 'Bearer <token>': no scheme/credential separator")}
	}
	if !strings.EqualFold(scheme, "Bearer") {
		// The scheme is not echoed either: on a header with no separator the
		// whole credential can land in this position.
		return "", &Error{Code: CodeInvalidRequest, Reason: ReasonUnsupportedScheme,
			err: errors.New("unsupported auth scheme: expected Bearer")}
	}
	token := strings.TrimLeft(rest, " ")
	if token == "" {
		return "", &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed,
			err: errors.New("expected 'Bearer <token>': empty credential")}
	}
	// Length first, then the character scan: the bound is O(1) and the scan is
	// O(n), so rejecting an oversized credential before walking it avoids doing
	// work proportional to attacker-chosen input. net/http's MaxHeaderBytes
	// already bounds this, so the ordering is hygiene rather than a fix.
	if len(token) > maxTokenLength {
		return "", &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed,
			err: fmt.Errorf("token length %d exceeds %d byte limit", len(token), maxTokenLength)}
	}
	// Reject anything outside printable ASCII (0x21-0x7E). This is
	// deliberately NOT the strict RFC 7235 token68 alphabet: that would forbid
	// characters some IdPs use in opaque tokens, and this package intentionally
	// passes opaque tokens through so a consumer can introspect them.
	// Printable-ASCII-only still catches CR/LF/NUL/ESC/DEL and space/tab (the
	// case token68 exists to rule out) without that risk.
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return "", &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed,
				err: errors.New("credential contains a non-printable-ASCII character")}
		}
	}
	return token, nil
}

// Validate verifies a bare JWT and returns the verified [Principal]. Use
// [ParseBearer] to extract the token from an Authorization header.
//
// Validate reads the clock once, verifies the signature, checks the claims,
// and applies the configured acceptance policy. Every failure is an *Error.
//
// If [Config.ExpiredTokenAdmission] admits an otherwise valid token that
// failed the expiration check, the returned principal has
// [Principal.AdmittedAfterExpiry] set.
func (v *Validator) Validate(ctx context.Context, token string) (Principal, error) {
	return v.validateAt(ctx, token, time.Now())
}

// validateAt is Validate with the clock reading supplied, so a TrustSet can
// use one reading for its own checks and the validator's.
func (v *Validator) validateAt(ctx context.Context, token string, now time.Time) (Principal, error) {
	claims, header, payload, source, err := v.verifySignature(ctx, token)
	if err != nil {
		return Principal{}, err
	}
	claimErr := jwt.NewValidator(v.claimValidatorOptions(now, true)...).Validate(claims)
	if claimErr != nil {
		// Preserve the sentinels that ParseWithClaims returns for claim failures.
		wrapped := fmt.Errorf("%w: %w", jwt.ErrTokenInvalidClaims, claimErr)
		origErr := mapParseError(wrapped, false)
		if v.cfg.ExpiredTokenAdmission != nil && errors.Is(claimErr, jwt.ErrTokenExpired) {
			return v.admitExpired(ctx, claims, header, payload, source, now, origErr)
		}
		return Principal{}, origErr
	}
	subject, subjectClaim, err := v.checkVerifiedClaims(claims)
	if err != nil {
		return Principal{}, err
	}
	if err := accept(&v.policy, claims, header, now); err != nil {
		return Principal{}, err
	}
	return buildPrincipal(
		claims, subject, subjectClaim, payload, v.trustRef, v.verification(claims, source), time.Time{},
	), nil
}

// verification reports how claims that passed accept were verified, given the
// source of the key that checked their signature.
func (v *Validator) verification(claims jwt.MapClaims, source KeySource) Verification {
	ver := Verification{KeySource: source, IssuerEnforced: v.cfg.Issuer != ""}
	if !v.policy.allowAnyAudience {
		ver.Audience, _ = checkAudience(claims["aud"], v.policy.audiences)
	}
	return ver
}

// verifySignature authenticates the claims, JOSE header, and original payload
// bytes, and reports the source of the key that verified the signature. It
// does not validate the claims.
//
// Nothing touching key material runs before the algorithm gate (RFC 8725 §3.1).
func (v *Validator) verifySignature(
	ctx context.Context, token string,
) (jwt.MapClaims, map[string]any, []byte, KeySource, error) {
	// A closed validator cannot reach key material, so say so plainly rather
	// than letting the caller discover it as a context error from deeper down.
	if v.closed() {
		return nil, nil, nil, KeySourceNone, &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: errors.New("validator is closed")}
	}
	hdrB64, payB64, err := jwtpeek.SplitCompact(token, maxTokenLength)
	if err != nil {
		return nil, nil, nil, KeySourceNone, &Error{Code: CodeInvalidToken, Reason: ReasonMalformed, err: err}
	}

	// Alg gate: read the UNVERIFIED header's alg and reject anything off the
	// allowlist BEFORE any key material is touched (RFC 8725 §3.1). This is a
	// structural check so mapParseError never has to guess at a message; the
	// result is only used for the gate, never trusted — golang-jwt re-parses
	// and enforces the same allowlist on the verified path below. The same step
	// refuses a header that is not strict JSON, so the gate and the parser see
	// one reading of the header.
	alg, hdrErr := unverifiedAlg(hdrB64)
	if hdrErr != nil {
		return nil, nil, nil, KeySourceNone, hdrErr
	}
	if !slices.Contains(v.algs, alg) {
		return nil, nil, nil, KeySourceNone, &Error{Code: CodeInvalidToken, Reason: ReasonUnsupportedAlg,
			err: errors.New("token alg is not in the allow-list")}
	}

	// The payload gets the same strict check as the header, after the gate so
	// a disallowed alg keeps its own reason. The decoded bytes are retained only
	// after verification succeeds.
	payload, payErr := unverifiedPayload(payB64)
	if payErr != nil {
		return nil, nil, nil, KeySourceNone, payErr
	}

	parser := jwt.NewParser(jwt.WithValidMethods(v.algs), jwt.WithStrictDecoding(), jwt.WithoutClaimsValidation())

	claims := jwt.MapClaims{}
	// kidSeen records whether the unverified header carried a kid, so the
	// "no candidate keys" error below can distinguish ReasonUnknownKID (kid
	// present, not found) from ReasonSignature (kid absent, nothing matched).
	var kidSeen bool
	var header map[string]any
	// source records which key source supplied the keys the signature was
	// checked against. It is read only when verification succeeds.
	var source KeySource
	tok, err := parser.ParseWithClaims(token, claims, func(tok *jwt.Token) (any, error) {
		header = tok.Header
		// RFC 7515 §4.1.11: we understand NO crit extensions, so any token
		// whose header carries a `crit` member must be rejected. golang-jwt
		// v5 does not inspect crit, so this is hand-written.
		if crit, hasCrit := tok.Header["crit"]; hasCrit {
			// crit is attacker-controlled and Error() is log-safe: report only
			// its shape (element count, when it is a slice), never render the
			// value itself. %v would pass CR/LF through unescaped (unlike %q
			// elsewhere in this package) and let a crafted crit member forge
			// log lines.
			n := -1
			if s, ok := crit.([]any); ok {
				n = len(s)
			}
			return nil, &Error{Code: CodeInvalidToken, Reason: ReasonCriticalHeader,
				err: fmt.Errorf("token header carries unsupported crit member (%d element(s))", n)}
		}
		var kid string
		if k, ok := tok.Header["kid"].(string); ok {
			kid = k
		}
		kidSeen = kid != ""
		keys, src, keyErr := v.verificationKeys(ctx, kid, tok.Method.Alg())
		source = src
		return keys, keyErr
	})
	if err != nil {
		return nil, nil, nil, KeySourceNone, mapParseError(err, kidSeen)
	}
	if tok == nil || !tok.Valid {
		return nil, nil, nil, KeySourceNone,
			&Error{Code: CodeInvalidToken, Reason: ReasonSignature, err: jwt.ErrTokenSignatureInvalid}
	}
	return claims, header, payload, source, nil
}

// checkVerifiedClaims applies additional checks to the original verified claims
// and returns the resolved non-empty subject and the claim name that supplied it.
func (v *Validator) checkVerifiedClaims(claims jwt.MapClaims) (string, string, error) {
	if err := v.checkLifetime(claims); err != nil {
		return "", "", err
	}
	return v.resolveSubject(claims)
}

// resolveSubject extracts the token's subject from `sub`, or from
// Config.SubjectFallbackClaims in configured order when `sub` is absent,
// returning both the subject value and the claim name that supplied it.
// A present `sub` that is empty, null, or non-string always fails closed and
// never falls back.
func (v *Validator) resolveSubject(claims jwt.MapClaims) (string, string, error) {
	if raw, present := claims[claimSub]; present {
		sub, ok := raw.(string)
		if !ok {
			return "", "", &Error{Code: CodeInvalidToken, Reason: ReasonSubject,
				err: fmt.Errorf("sub claim has unsupported type %T", raw)}
		}
		if sub == "" {
			return "", "", &Error{Code: CodeInvalidToken, Reason: ReasonSubject,
				err: errors.New("missing or empty sub claim")}
		}
		return sub, claimSub, nil
	}
	if len(v.cfg.SubjectFallbackClaims) == 0 {
		return "", "", &Error{Code: CodeInvalidToken, Reason: ReasonSubject,
			err: errors.New("missing or empty sub claim")}
	}
	for _, name := range v.cfg.SubjectFallbackClaims {
		if s, ok := claims[name].(string); ok && strings.TrimSpace(s) != "" {
			return s, name, nil
		}
	}
	return "", "", &Error{Code: CodeInvalidToken, Reason: ReasonSubject,
		err: fmt.Errorf("missing sub claim and no usable subject in fallback claims: %s",
			strings.Join(quotedNames(v.cfg.SubjectFallbackClaims), ", "))}
}

// buildPrincipal builds the Principal from verified, accepted claims.
//
// Issuer comes from the VERIFIED claim rather than from Config: when
// Config.Issuer is empty (JWKSURL-only, iss verification disabled) the claim is
// the only thing that reports who actually issued the token.
func buildPrincipal(
	claims jwt.MapClaims, subject, subjectClaim string, payload []byte,
	trust TrustRef, ver Verification, admittedAfterExpiry time.Time,
) Principal {
	p := Principal{
		Issuer:              stringClaim(claims, "iss"),
		Subject:             subject,
		SubjectClaim:        subjectClaim,
		Name:                stringClaim(claims, "name"),
		Claims:              deepCopy(map[string]any(claims)).(map[string]any),
		Scopes:              parseScopes(claims),
		AdmittedAfterExpiry: admittedAfterExpiry,
		Trust:               trust,
		Verification:        ver,
		method:              MethodBearerJWT,
	}
	if payload != nil {
		p.payload = &verifiedPayload{data: &payload}
	}
	return p
}

// claimValidatorOptions sets the issuer and temporal policy at a fixed instant.
// Audience is checked separately by accept.
func (v *Validator) claimValidatorOptions(now time.Time, requireExp bool) []jwt.ParserOption {
	opts := []jwt.ParserOption{
		// iat, when present, must not be in the future beyond leeway.
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(func() time.Time { return now }),
	}
	if requireExp {
		opts = append(opts, jwt.WithExpirationRequired())
	}
	// DisableLeeway expresses zero clock-skew tolerance explicitly: Leeway==0
	// otherwise defaults to 60s (see Config.Leeway), which cannot itself mean
	// "no skew".
	if v.cfg.DisableLeeway {
		opts = append(opts, jwt.WithLeeway(0))
	} else {
		opts = append(opts, jwt.WithLeeway(v.cfg.Leeway))
	}
	// The iss option is added only when configured. An empty Issuer is allowed
	// with an explicit JWKSURL or in the internal issuerless ProviderOnly mode.
	if v.cfg.Issuer != "" {
		// iss is compared byte-exact (OIDC Core §3.1.3.2); NO TrimSpace.
		opts = append(opts, jwt.WithIssuer(v.cfg.Issuer))
	}
	return opts
}

// unverifiedAlg checks an encoded header for strict JSON and extracts its alg
// by exact name. A missing alg (including a null header) reaches the allowlist
// gate as an empty string, preserving ReasonUnsupportedAlg for bearer JWTs.
func unverifiedAlg(segment string) (string, *Error) {
	hdr, err := decodeJWTJSON(segment, "header")
	if err != nil {
		return "", err
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(hdr, &header); err != nil {
		return "", &Error{Code: CodeInvalidToken, Reason: ReasonMalformed,
			err: errors.New("token header is not a JSON object")}
	}
	rawAlg, ok := header["alg"]
	if !ok {
		return "", nil
	}
	var alg string
	if err := json.Unmarshal(rawAlg, &alg); err != nil {
		return "", &Error{Code: CodeInvalidToken, Reason: ReasonMalformed,
			err: errors.New("token header alg is not a string")}
	}
	return alg, nil
}

// unverifiedPayload checks an encoded payload for strict JSON and returns the
// original bytes. The caller handles claim set shape and semantics.
func unverifiedPayload(segment string) ([]byte, *Error) {
	return decodeJWTJSON(segment, "payload")
}

// mapParseError converts a golang-jwt error into the package's *Error. A
// keyfunc *Error (crit/unknown-kid/keys-unavailable) is checked first so it
// is not shadowed by the generic sentinel mapping. The alg gate runs before
// the parser, so ErrTokenSignatureInvalid here is always a genuine signature
// failure, never an alg rejection.
func mapParseError(err error, kidSeen bool) error {
	var authnErr *Error
	if errors.As(err, &authnErr) {
		return authnErr
	}
	switch {
	case errors.Is(err, jwt.ErrTokenMalformed):
		// Parser errors may include attacker-controlled token text. Quote it
		// before returning because authn errors can reach logs.
		return &Error{Code: CodeInvalidToken, Reason: ReasonMalformed,
			err: fmt.Errorf("token payload is not a valid claim set: %s", quoteUntrusted(err.Error()))}
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return &Error{Code: CodeInvalidToken, Reason: ReasonSignature, err: err}
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		// The keyfunc returned an empty candidate set. With a kid present the
		// filtered set is only empty when the kid matched nothing, which the
		// unknown-kid path already recorded; reaching here means the kid was
		// absent and no key matched.
		if kidSeen {
			return &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID, err: err}
		}
		return &Error{Code: CodeInvalidToken, Reason: ReasonSignature, err: err}
	case errors.Is(err, jwt.ErrTokenExpired):
		return &Error{Code: CodeInvalidToken, Reason: ReasonExpired, err: err}
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return &Error{Code: CodeInvalidToken, Reason: ReasonNotYetValid, err: err}
	case errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return &Error{Code: CodeInvalidToken, Reason: ReasonIssuedInFuture, err: err}
	case errors.Is(err, jwt.ErrTokenRequiredClaimMissing):
		// golang-jwt raises ErrTokenRequiredClaimMissing (NOT
		// ErrTokenInvalidIssuer) when a required claim is absent OR has the
		// wrong type. The wrapped message names the claim, which we match to
		// map to a per-claim reason. None of these may be ReasonMalformed:
		// that pair is the load-bearing introspection-fallback trigger
		// (errors.go), and a signed JWT missing iss/exp is a claim-policy
		// failure, not an opaque token worth introspecting.
		msg := err.Error()
		switch {
		case strings.Contains(msg, "iss claim is required"):
			return &Error{Code: CodeInvalidToken, Reason: ReasonIssuer, err: err}
		case strings.Contains(msg, "exp claim is required"):
			return &Error{Code: CodeInvalidToken, Reason: ReasonExpirationMissing, err: err}
		default:
			return &Error{Code: CodeInvalidToken, Reason: ReasonMissingClaim, err: err}
		}
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return &Error{Code: CodeInvalidToken, Reason: ReasonIssuer, err: err}
	default:
		// By the time mapParseError runs, unverifiedAlg (see Validate) has
		// already rejected any structurally-invalid non-JWT BEFORE the parser
		// ran, and jwt.ErrTokenMalformed (the only genuine "may be an opaque
		// token" signal) has its own case above. So anything reaching here
		// parsed as a JWT and merely failed some claim check this switch does
		// not name — e.g. jwt.ErrInvalidType from a wrong-typed claim such as
		// a numeric iss. That must not be ReasonMalformed: doing so would
		// silently route every unenumerated golang-jwt error into ToolHive's
		// introspection fallback.
		// Any other parser error may include attacker-controlled token text.
		// Quote it before returning because authn errors can reach logs.
		return &Error{Code: CodeInvalidToken, Reason: ReasonInvalidClaims,
			err: fmt.Errorf("token claims are invalid: %s", quoteUntrusted(err.Error()))}
	}
}

// checkLifetime rejects tokens whose exp-iat span exceeds the configured
// MaxTokenLifetime, when both claims are present. A token without iat skips
// the check entirely (many IdPs omit it).
func (v *Validator) checkLifetime(claims jwt.MapClaims) error {
	// Zero means the caller opted out of a lifetime bound (the default).
	if v.cfg.MaxTokenLifetime == 0 {
		return nil
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return nil
	}
	iat, ok := issuedAt(claims)
	if !ok {
		return nil
	}
	if exp.Sub(iat) > v.cfg.MaxTokenLifetime {
		return &Error{Code: CodeInvalidToken, Reason: ReasonLifetime,
			err: fmt.Errorf("token lifetime %s exceeds maximum %s",
				exp.Sub(iat), v.cfg.MaxTokenLifetime)}
	}
	return nil
}

// issuedAt reads the iat claim, reporting whether it was PRESENT rather than
// whether it was non-zero.
//
// jwt.MapClaims.GetIssuedAt cannot distinguish the two: it returns a nil
// NumericDate for a numeric zero, so `iat: 0` — a perfectly valid NumericDate
// meaning the Unix epoch — reads as absent and silently skips the lifetime
// check, no matter how distant exp is. Inspecting the raw claim closes that
// bypass.
//
// A non-numeric iat cannot reach here: the parser runs WithIssuedAt, which
// rejects a wrong-typed claim before verification completes. The type switch is
// a backstop, and an unrecognized type is reported as absent (the pre-existing
// behavior) rather than guessed at.
func issuedAt(claims jwt.MapClaims) (time.Time, bool) {
	raw, present := claims["iat"]
	if !present {
		return time.Time{}, false
	}
	switch n := raw.(type) {
	case float64:
		return time.Unix(int64(n), 0), true
	case int64:
		return time.Unix(n, 0), true
	case int:
		return time.Unix(int64(n), 0), true
	case json.Number:
		secs, err := n.Int64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(secs, 0), true
	default:
		return time.Time{}, false
	}
}

// stringClaim extracts a string claim, tolerating a missing or non-string
// value (returns "").
func stringClaim(claims jwt.MapClaims, name string) string {
	if s, ok := claims[name].(string); ok {
		return s
	}
	return ""
}

// verificationKeys implements the keyfunc: it resolves candidate verification
// keys for a token carrying the given (possibly empty) kid and algorithm.
//
// A configured KeyProvider is consulted FIRST and short-circuits on a hit,
// matching the order ToolHive's validator uses. That ordering is what makes the
// embedded-issuer topology work: the local keys resolve without any HTTP, so a
// JWKS endpoint that is not yet listening (or not routable) never blocks
// validation. On a provider miss the JWKS path below still runs, so a validator
// with both sources configured can verify tokens from either.
//
// It also reports which source supplied the keys. A provider hit returns only
// provider keys, so a signature that fails against them is an error and never
// falls back to the JWKS: the source of a verified token is always the source
// whose key verified it.
func (v *Validator) verificationKeys(ctx context.Context, kid, alg string) (any, KeySource, error) {
	// Bind every cache operation to the validator's lifetime as well as the
	// request. The jwx cache's controller goroutines stop when v.ctx is
	// canceled, so a Lookup issued with only the request context after Close
	// sends on a channel with no remaining receiver and blocks forever — a
	// graceful-shutdown hang for any request still in flight.
	ctx, cancel := v.withLifetime(ctx)
	defer cancel()

	if v.cfg.KeyProvider != nil {
		set, handled, err := v.providerKeySet(ctx, kid, alg)
		if handled || err != nil {
			return set, KeySourceProvider, err
		}
	}

	set, err := v.jwksKeySet(ctx, kid, alg)
	return set, KeySourceJWKS, err
}

// jwksKeySet resolves candidates from the cached JWKS, refreshing once for an
// unknown kid. ctx must already be bound to the validator's lifetime.
func (v *Validator) jwksKeySet(ctx context.Context, kid, alg string) (any, error) {
	// The staleness bound applies only to JWKS material: KeyProvider keys are
	// resolved in-process above and are never stale.
	if !v.jwksFresh() {
		return nil, &Error{Code: CodeUnavailable, Reason: ReasonKeysStale,
			err: fmt.Errorf("cached JWKS for %s is %s old, exceeding the %s bound, and a refresh did not succeed",
				v.activeJWKSURL(), v.staleness().Round(time.Second), v.cfg.MaxJWKSStaleness)}
	}

	set, keys, err := v.lookupCandidates(ctx, kid, alg, "")
	if err != nil {
		// If the cache was registered while the JWKS endpoint was unavailable
		// (hybrid KeyProvider startup or deferred JWKS init), lookup fails
		// until a fetch succeeds. Trigger a refreshFloor-gated refresh instead
		// of waiting for the background refresh interval.
		var authErr *Error
		if ctx.Err() == nil && !v.closed() &&
			errors.As(err, &authErr) && authErr.Reason == ReasonKeysUnavailable {
			if _, refreshErr := v.refreshOnce(); refreshErr != nil {
				return nil, &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
					err: fmt.Errorf("JWKS refresh for %s failed: %w", v.activeJWKSURL(), refreshErr)}
			}
			set, keys, err = v.lookupCandidates(ctx, kid, alg, " after refresh")
		}
		if err != nil {
			return nil, err
		}
	}
	if len(keys) > 0 || kid == "" {
		return verificationKeySet(keys), nil
	}
	return v.resolveUnknownKID(ctx, set, kid, alg)
}

// resolveUnknownKID handles an exact-kid JWKS miss: rate-limited refresh,
// negative-cache bookkeeping, and optional bounded fallback on the same set.
func (v *Validator) resolveUnknownKID(ctx context.Context, set jwk.Set, kid, alg string) (any, error) {
	if !v.knownBadKID(kid) {
		refreshed, refreshErr := v.refreshOnce()
		if refreshErr != nil {
			return nil, &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
				err: fmt.Errorf("JWKS refresh for unknown kid %s failed: %w", quoteUntrusted(kid), refreshErr)}
		}
		var keys []crypto.PublicKey
		var err error
		set, keys, err = v.lookupCandidates(ctx, kid, alg, " after refresh")
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 {
			return verificationKeySet(keys), nil
		}
		// Only cache an exact miss after an actual fetch, not after the
		// refresh floor suppressed it. The cache does not track signatures.
		if refreshed {
			v.recordBadKID(kid)
		}
	} else if !v.cfg.UnknownKIDFallback {
		return nil, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID,
			err: fmt.Errorf("kid %s not in JWKS (negative cache)", quoteUntrusted(kid))}
	}

	if !v.cfg.UnknownKIDFallback {
		return nil, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID,
			err: fmt.Errorf("kid %s not in JWKS", quoteUntrusted(kid))}
	}
	// Use the same snapshot that missed the exact kid. A background refresh
	// must not introduce an exact match between lookup and fallback.
	keys, why := candidateKeys(set, "", alg, maxFallbackKeyCandidates+1)
	return fallbackKeySet(kid, keys, why)
}

// providerKeySet resolves candidates from the configured KeyProvider.
//
// handled reports whether the provider settled the question: true on a hit, and
// also true on a miss when there is no JWKS to fall back to. A false handled
// with a nil error means "provider missed, try the JWKS".
func (v *Validator) providerKeySet(ctx context.Context, kid, alg string) (any, bool, error) {
	provided, err := v.keysFromProvider(ctx)
	if err != nil {
		return nil, true, err
	}
	var local []crypto.PublicKey
	var why keyRejection
	if v.cfg.UnknownKIDFallback && kid != "" {
		local, why = selectProviderCandidates(provided, kid, alg, maxKeyCandidates, true)
	} else {
		local, why = providerCandidates(provided, kid, alg)
	}
	if len(local) > 0 {
		return verificationKeySet(local), true, nil
	}
	// The provider offered a key for this kid but it is unusable — a weak
	// modulus, a declared alg that disagrees, a malformed key. That is permanent
	// and specific, so report it instead of falling through to the JWKS and
	// eventually reporting unknown_kid for a key that is right here.
	if why != rejectNone {
		return nil, true, &Error{Code: CodeInvalidToken, Reason: ReasonKeyUnsupported,
			err: fmt.Errorf("key provider offered no usable key for alg %q: %s", alg, why)}
	}
	// Provider miss. When there is no JWKS to fall back to (ProviderOnly, or an
	// embedded issuer with no reachable endpoint), settle the miss here. If a
	// hybrid KeyProvider validator deferred JWKS setup on a canceled build
	// context, initialize the JWKS cache lazily now. Checking v.jwks
	// unconditionally after the jwksDeferred load handles the race where a
	// concurrent goroutine published v.jwks and cleared jwksDeferred between
	// our first v.jwks check and our jwksDeferred check.
	if v.jwks.Load() != nil {
		return nil, false, nil
	}
	if v.jwksDeferred.Load() {
		if err := v.initDeferredJWKS(ctx); err != nil {
			return nil, true, err
		}
	}
	if v.jwks.Load() != nil {
		return nil, false, nil
	}
	if kid != "" && v.cfg.UnknownKIDFallback {
		local, why = selectProviderCandidates(provided, "", alg, maxFallbackKeyCandidates+1, false)
		set, err := fallbackKeySet(kid, local, why)
		return set, true, err
	}
	return nil, true, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID,
		err: fmt.Errorf("kid %s not offered by the key provider and no JWKS is configured", quoteUntrusted(kid))}
}

// fallbackKeySet refuses an overflow before any keys reach the verifier. Both
// selectors stop at the first eligible key beyond the cap.
func fallbackKeySet(kid string, keys []crypto.PublicKey, why keyRejection) (any, error) {
	switch {
	case len(keys) > maxFallbackKeyCandidates:
		return nil, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID,
			err: fmt.Errorf("fallback for unknown kid %s exceeds the limit of %d eligible keys",
				quoteUntrusted(kid), maxFallbackKeyCandidates)}
	case len(keys) > 0:
		return verificationKeySet(keys), nil
	case why != rejectNone:
		return nil, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID,
			err: fmt.Errorf("no eligible fallback key for unknown kid %s: %s", quoteUntrusted(kid), why)}
	default:
		return nil, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownKID,
			err: fmt.Errorf("no eligible fallback key for unknown kid %s", quoteUntrusted(kid))}
	}
}

func verificationKeySet(keys []crypto.PublicKey) jwt.VerificationKeySet {
	set := jwt.VerificationKeySet{Keys: make([]jwt.VerificationKey, 0, len(keys))}
	for _, key := range keys {
		set.Keys = append(set.Keys, key)
	}
	return set
}

// lookupCandidates reads the cached JWKS and resolves eligible candidates,
// converting both failure shapes into the package's *Error.
//
// It returns an empty slice with a nil error for the one case the caller must
// handle itself: nothing matched the kid, which is recoverable by a refresh. A
// key that was FOUND and rejected as ineligible is not recoverable — no refresh
// changes a 1024-bit modulus or a `use: enc` — so that is reported here as
// ReasonKeyUnsupported rather than left to the caller's unknown-kid path, which
// would otherwise spend a fetch and a negative-cache entry on it per request.
//
// stage is appended to the detail message ("" or " after refresh") so the two
// call sites stay distinguishable in a log.
func (v *Validator) lookupCandidates(ctx context.Context, kid, alg, stage string) (jwk.Set, []crypto.PublicKey, error) {
	jwksURL := v.activeJWKSURL()
	set, err := v.lookupJWKS(ctx)
	if err != nil {
		// "Registered but first fetch pending" is reported distinctly; any
		// other lookup failure also means key material is unreachable.
		if errors.Is(err, httprc.ErrNotReady()) {
			return nil, nil, &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
				err: fmt.Errorf("JWKS fetch pending for %s: %w", jwksURL, err)}
		}
		return nil, nil, &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: fmt.Errorf("JWKS unavailable for %s%s: %w", jwksURL, stage, err)}
	}

	keys, why := candidateKeys(set, kid, alg, maxKeyCandidates)
	if len(keys) == 0 && why != rejectNone {
		return nil, nil, &Error{Code: CodeInvalidToken, Reason: ReasonKeyUnsupported,
			err: fmt.Errorf("no usable key for alg %q%s: %s", alg, stage, why)}
	}
	return set, keys, nil
}

func (v *Validator) activeJWKSURL() string {
	if st := v.jwks.Load(); st != nil {
		return st.url
	}
	return v.jwksURL
}

// lookupJWKS reads the cached JWKS. The jwkfetch cache type-asserts the
// resource its controller returns, and a controller stopped by Close can hand
// back a nil one, so a Close that lands while a lookup is in flight panics
// inside the library. That panic is reported as an error; a panic on a
// validator that is still open is not this race and is re-raised.
func (v *Validator) lookupJWKS(ctx context.Context) (jwk.Set, error) {
	return v.lookupJWKSState(ctx, v.jwks.Load())
}

func (v *Validator) lookupJWKSState(ctx context.Context, st *jwksState) (set jwk.Set, err error) {
	defer v.recoverClosed(&err)
	return st.cache.Lookup(ctx, st.url)
}

// refreshJWKS refetches the JWKS. Cache.Refresh ends in the same lookup as
// lookupJWKS and has the same Close race, so it is guarded the same way.
func (v *Validator) refreshJWKS(ctx context.Context) error {
	return v.refreshJWKSState(ctx, v.jwks.Load())
}

func (v *Validator) refreshJWKSState(ctx context.Context, st *jwksState) (err error) {
	defer v.recoverClosed(&err)
	_, err = st.cache.Refresh(ctx, st.url)
	return err
}

// recoverClosed turns a panic into *err only when the validator is closed.
// Call it directly from a defer.
func (v *Validator) recoverClosed(err *error) {
	if r := recover(); r != nil {
		if !v.closed() {
			panic(r)
		}
		*err = errors.New("validator was closed during the JWKS operation")
	}
}

// candidateKeys selects up to limit eligible keys matching kid (or all
// eligible keys when kid is empty). A fallback scan passes
// maxFallbackKeyCandidates+1 as limit to detect overflow without exporting
// further keys.
func candidateKeys(set jwk.Set, kid, alg string, limit int) ([]crypto.PublicKey, keyRejection) {
	var out []crypto.PublicKey
	// why records the cause for a key that MATCHED the kid filter but was then
	// found ineligible. It is what lets verificationKeys distinguish "no key
	// carries that kid" from "the key is here and unusable"; the first cause wins,
	// since reporting one concrete reason beats summarising several.
	why := rejectNone
	for i := range set.Len() {
		key, ok := set.Key(i)
		if !ok {
			continue
		}
		// kid filter: with a kid, only matching keys; without, every key.
		if kid != "" {
			keyID, hasID := key.KeyID()
			if !hasID || keyID != kid {
				continue
			}
		}
		raw, r := keyEligible(key, alg)
		if r != rejectNone {
			if why == rejectNone {
				why = r
			}
			continue
		}
		out = append(out, raw)
		if len(out) == limit {
			break
		}
	}
	if len(out) > 0 {
		// Something is usable, so any rejection along the way is not a failure.
		return out, rejectNone
	}
	return out, why
}

// keyEligible applies JWK metadata filters before exporting the public key
// once, then checks the exported key's type, curve and strength.
func keyEligible(key jwk.Key, alg string) (crypto.PublicKey, keyRejection) {
	// use, when present, must be exactly "sig" (RFC 7517 §4.2 makes use
	// optional, but a present value that isn't sig — "enc" or anything else —
	// means the key was not published for verification). An absent use passes.
	if use, hasUse := key.KeyUsage(); hasUse && use != string(jwk.ForSignature) {
		return nil, rejectKeyUse
	}
	// key_ops, when present, must contain "verify" (RFC 7517 §4.3).
	if ops, hasOps := key.KeyOps(); hasOps && !slices.Contains(ops, jwk.KeyOpVerify) {
		return nil, rejectKeyOps
	}
	// A JWK that declares alg must match the token's alg (RFC 8725 §3.9).
	if keyAlg, hasAlg := key.Algorithm(); hasAlg && keyAlg.String() != alg {
		return nil, rejectDeclaredAlg
	}
	if why := keyTypeMatchesAlg(key, alg); why != rejectNone {
		return nil, why
	}
	raw, err := exportKey(key, alg)
	if err != nil {
		return nil, rejectExport
	}
	if why := providerKeyTypeMatchesAlg(raw, alg); why != rejectNone {
		return nil, why
	}
	return raw, rejectNone
}

// keyTypeMatchesAlg checks JWK type and curve metadata before export.
func keyTypeMatchesAlg(key jwk.Key, alg string) keyRejection {
	switch {
	case alg == algEdDSA:
		return ed25519KeyEligible(key)
	case strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS"):
		if key.KeyType().String() != "RSA" {
			return rejectKeyType
		}
		return rejectNone
	case strings.HasPrefix(alg, "ES"):
		if key.KeyType().String() != "EC" {
			return rejectKeyType
		}
		ec, ok := key.(jwk.ECDSAPublicKey)
		if !ok {
			return rejectExport
		}
		if crv, has := ec.Crv(); !has || !curveMatchesAlg(crv.String(), alg) {
			return rejectCurve
		}
		return rejectNone
	default:
		// Unreachable via Validate: the alg gate runs before key selection.
		return rejectKeyType
	}
}

// ed25519KeyEligible checks only OKP metadata; export and size checks follow
// in keyEligible.
func ed25519KeyEligible(key jwk.Key) keyRejection {
	if key.KeyType().String() != "OKP" {
		return rejectKeyType
	}
	okp, ok := key.(jwk.OKPPublicKey)
	if !ok {
		return rejectExport
	}
	if crv, has := okp.Crv(); !has || crv != jwa.Ed25519() {
		return rejectCurve
	}
	return rejectNone
}

// curveMatchesAlg maps the ES* alg to its required NIST curve.
func curveMatchesAlg(curveName, alg string) bool {
	switch alg {
	case algES256:
		return curveName == "P-256"
	case algES384:
		return curveName == "P-384"
	case algES512:
		return curveName == "P-521"
	default:
		return false
	}
}

// exportKey converts a single JWK to the *rsa.PublicKey, *ecdsa.PublicKey or
// ed25519.PublicKey appropriate for the token alg.
func exportKey(key jwk.Key, alg string) (any, error) {
	switch {
	case alg == algEdDSA:
		raw, err := jwk.Export[ed25519.PublicKey](key)
		if err != nil {
			return nil, err
		}
		return raw, nil
	case strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS"):
		raw, err := jwk.Export[*rsa.PublicKey](key)
		if err != nil {
			return nil, err
		}
		return raw, nil
	case strings.HasPrefix(alg, "ES"):
		raw, err := jwk.Export[*ecdsa.PublicKey](key)
		if err != nil {
			return nil, err
		}
		return raw, nil
	default:
		// Unreachable via Validate: the alg gate admits only the allow-listed algs.
		return nil, fmt.Errorf("unsupported alg %q", alg)
	}
}

// refreshOnce triggers at most one JWKS refresh within refreshFloor,
// serialized by refreshMu: a second concurrent caller blocks, then sees a
// fresh lastRefresh and skips the network fetch. This is the unknown-kid
// recovery path (H1), deliberately implemented as mutex+timestamp rather than
// pulling in golang.org/x/sync/singleflight.
//
// It reports whether a fetch was actually attempted (refreshed): within
// refreshFloor the fetch is skipped and refreshed is false, so a caller can
// avoid negative-caching a kid when no fetch actually happened (the kid may
// have been rotated in but not yet visible because the floor suppressed the
// fetch). A skipped fetch still reports the last fetch's error so coalesced
// callers see the same outage instead of falling through on stale keys.
//
// The refresh runs on a context derived from the validator's lifetime context
// (v.ctx) with a bounded timeout, NOT the per-request context: the refresh
// outlives the request that triggered it, and a client disconnect mid-refresh
// must not cancel a shared JWKS fetch.
func (v *Validator) refreshOnce() (bool, error) {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	if time.Since(v.lastRefresh) < refreshFloor {
		return false, v.lastRefreshErr
	}
	// The refresh outlives the request that triggered it: derive from the
	// validator's lifetime context, not the per-request ctx.
	refreshCtx, cancel := context.WithTimeout(v.ctx, defaultHTTPTimeout)
	defer cancel()
	err := v.refreshJWKS(refreshCtx)
	now := time.Now()
	v.lastRefresh = now
	v.lastRefreshErr = err
	if err == nil {
		v.lastSuccess = now
	}
	return true, err
}

// jwksFresh reports whether cached JWKS material is within
// Config.MaxJWKSStaleness, attempting one refresh first if it is not.
//
// Attempting the refresh rather than only reading a timestamp is what makes the
// bound safe to enable: this package cannot observe the jwx cache's BACKGROUND
// refreshes (httprc exposes no last-success accessor), so a purely
// timestamp-based check would reject perfectly fresh keys whenever the
// background refresh happened to be the one keeping them current. The
// refreshFloor still applies: if it suppresses the fetch and the last observed
// success is too old, validation refuses the keys.
func (v *Validator) jwksFresh() bool {
	if v.cfg.MaxJWKSStaleness <= 0 {
		return true // bound disabled
	}
	if v.staleness() <= v.cfg.MaxJWKSStaleness {
		return true
	}
	// Stale: try to prove the issuer is reachable before refusing to serve.
	if _, err := v.refreshOnce(); err != nil {
		return false
	}
	return v.staleness() <= v.cfg.MaxJWKSStaleness
}

// staleness reports how long it has been since a JWKS fetch last succeeded.
func (v *Validator) staleness() time.Duration {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	return time.Since(v.lastSuccess)
}

// knownBadKID reports whether kid is in the negative cache (within TTL).
func (v *Validator) knownBadKID(kid string) bool {
	v.negativeMu.Lock()
	defer v.negativeMu.Unlock()
	expiry, ok := v.negativeKids[kid]
	return ok && time.Now().Before(expiry)
}

// recordBadKID records kid in the negative cache with a TTL, evicting the
// oldest entry when the cache is full (bounded in entry count, not only TTL).
func (v *Validator) recordBadKID(kid string) {
	v.negativeMu.Lock()
	defer v.negativeMu.Unlock()
	if v.negativeKids == nil {
		v.negativeKids = make(map[string]time.Time)
	}
	if len(v.negativeKids) >= negativeCacheMaxEntries {
		// Evict the oldest entry. The map is small (128) so a linear scan is
		// fine; this path is only hit under a kid-spraying attack.
		var oldestKid string
		var oldestExpiry time.Time
		for k, expiry := range v.negativeKids {
			if oldestKid == "" || expiry.Before(oldestExpiry) {
				oldestKid = k
				oldestExpiry = expiry
			}
		}
		delete(v.negativeKids, oldestKid)
	}
	v.negativeKids[kid] = time.Now().Add(negativeCacheTTL)
}
