// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stacklok/toolhive-core/authn"
	"github.com/stacklok/toolhive-core/authn/internal/authnint"
	"github.com/stacklok/toolhive-core/authn/internal/jwtpeek"
)

const (
	maxJWTLength = 16 << 10
	typeJWT      = "JWT"
	typeJOSE     = "JOSE"
)

var jwtAlgs = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
}

// JWTConfig configures JWT-SVID verification.
type JWTConfig struct {
	// Audiences is the default acceptable set for trusts without an override.
	// Every trust must resolve to a non-empty set.
	Audiences []string
	// AllowMultipleAudiences permits more than one audience in a JWT-SVID.
	// At least one must still match the trust's acceptable set. By default a
	// JWT-SVID must carry exactly one audience, which JWT-SVID §3 recommends
	// but does not require.
	AllowMultipleAudiences bool
	// MaxRemainingLifetime caps the time until expiration. Zero disables the cap.
	// Unlike authn.Config.MaxRemainingLifetime, which truncates exp to whole
	// seconds, it compares the fractional exp without leeway, so a token whose
	// exp is a fraction of a second past the cap is rejected.
	MaxRemainingLifetime time.Duration
	// Leeway follows the same rules as authn.Config.Leeway.
	Leeway time.Duration
	// DisableLeeway follows the same rules as authn.Config.DisableLeeway.
	DisableLeeway bool
	// Algs restricts signature algorithms to a subset of RS, PS and ES
	// (256, 384 and 512). An empty slice allows all nine.
	Algs []string
	// Checks run in order after all built-in checks have passed.
	Checks []authn.Check
}

// JWTVerifier verifies JWT-SVIDs against bundles selected by trust domain.
// It is safe for concurrent use and needs no Close.
type JWTVerifier struct {
	routes map[string]jwtRoute
	algs   []string
	clock  func() time.Time
}

var _ authn.Verifier = (*JWTVerifier)(nil)

type jwtRoute struct {
	validator *authn.Validator
	ref       authn.TrustRef
	notAfter  time.Time
}

// NewJWTVerifier configures JWT-SVID verification without fetching any bundles.
// Each verification reads the selected trust's current bundle.
func NewJWTVerifier(trusts []Trust, cfg JWTConfig, opts ...VerifierOption) (*JWTVerifier, error) {
	validated, err := validateTrusts(trusts)
	if err != nil {
		return nil, err
	}
	vc, err := newVerifierConfig(opts...)
	if err != nil {
		return nil, err
	}
	if cfg.MaxRemainingLifetime < 0 {
		return nil, fmt.Errorf("spiffe: max remaining lifetime must not be negative: %s", cfg.MaxRemainingLifetime)
	}
	algs := slices.Clone(cfg.Algs)
	if len(algs) == 0 {
		algs = slices.Clone(jwtAlgs)
	}
	for i, alg := range algs {
		if !slices.Contains(jwtAlgs, alg) || slices.Contains(algs[:i], alg) {
			return nil, fmt.Errorf("spiffe: algs[%d] is not a supported algorithm or repeats an earlier entry: %q", i, alg)
		}
	}

	newValidator := func(trustDomain string, source BundleSource, auds []string) (*authn.Validator, error) {
		checks := make([]authn.Check, 0, 1+len(cfg.Checks))
		checks = append(checks, jwtProfileCheck(trustDomain, cfg.AllowMultipleAudiences, cfg.MaxRemainingLifetime))
		checks = append(checks, cfg.Checks...)
		// The issuerless validator rejects an empty audience set and validates
		// and copies both the audience and check policy. It never calls the
		// key provider at construction.
		inner, err := authnint.NewIssuerlessValidator(authn.Config{
			ProviderOnly:          true,
			KeyProvider:           bundleKeyProvider{source: source},
			Audiences:             auds,
			AcceptedTokenTypes:    []string{typeJWT, typeJOSE},
			AllowMissingTokenType: true,
			Algs:                  algs,
			Leeway:                cfg.Leeway,
			DisableLeeway:         cfg.DisableLeeway,
			Checks:                checks,
		})
		if err != nil {
			return nil, err
		}
		return inner.(*authn.Validator), nil
	}

	// Check the settings shared by every trust once, so an error in them is not
	// reported against whichever trust domain happens to come first.
	probeAuds := cfg.Audiences
	if len(probeAuds) == 0 {
		probeAuds = []string{"spiffe-config-probe"}
	}
	if _, err := newValidator(trusts[0].TrustDomain, UnavailableBundleSource(nil), probeAuds); err != nil {
		return nil, fmt.Errorf("spiffe: JWT config: %w", err)
	}

	routes := make(map[string]jwtRoute, len(validated))
	for _, input := range trusts {
		trust := validated[input.TrustDomain]
		auds := trust.Audiences
		if len(auds) == 0 {
			auds = cfg.Audiences
		}
		validator, err := newValidator(trust.TrustDomain, trust.Source, auds)
		if err != nil {
			return nil, fmt.Errorf("spiffe: JWT trust domain %q: %w", trust.TrustDomain, err)
		}
		routes[trust.TrustDomain] = jwtRoute{
			validator: validator,
			ref:       authn.TrustRef{ID: trust.ID, TrustDomain: trust.TrustDomain, Tag: trust.Tag},
			notAfter:  trust.NotAfter,
		}
	}
	return &JWTVerifier{routes: routes, algs: algs, clock: vc.clock}, nil
}

// Verify authenticates a bare JWT-SVID. ReasonUnknownTrustDomain means no
// configured trust claimed the token and no bundle was consulted.
func (v *JWTVerifier) Verify(ctx context.Context, raw string) (authn.Principal, error) {
	header, td, err := peekJWTRoute(raw)
	if err != nil {
		return authn.Principal{}, err
	}
	route, ok := v.routes[td]
	if !ok {
		return authn.Principal{}, invalidSVID(authn.ReasonUnknownTrustDomain, "no trust for the JWT-SVID trust domain")
	}
	if err := v.checkJWTHeader(header); err != nil {
		return authn.Principal{}, err
	}
	now := v.clock()
	if !route.notAfter.IsZero() && !now.Before(route.notAfter) {
		return authn.Principal{}, authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonTrustStale), true,
			fmt.Errorf("JWT trust %q is past its NotAfter", route.ref.ID))
	}
	verified, err := authnint.ValidateAt(ctx, route.validator, raw, now)
	if err != nil {
		return authn.Principal{}, jwtValidationError(err)
	}
	p := verified.(authn.Principal)
	p.Issuer, p.Scopes, p.Name = "", nil, ""
	// The bundle key provider is internal, not Config.KeyProvider, so these facts
	// would mislead a caller that trusts KeySourceProvider.
	p.Verification = authn.Verification{}
	p.Trust = route.ref
	authnint.StampMethod(&p, string(authn.MethodSPIFFEJWT))
	return p, nil
}

func peekJWTRoute(raw string) (map[string]json.RawMessage, string, error) {
	hdr, payload, err := jwtpeek.SplitCompact(raw, maxJWTLength)
	if err != nil {
		return nil, "", malformedSVID(err, false)
	}
	header, err := decodeJWTObject(hdr)
	if err != nil {
		return nil, "", err
	}
	claims, err := decodeJWTObject(payload)
	if err != nil {
		return nil, "", err
	}
	sub := jwtString(claims["sub"])
	const scheme = "spiffe:"
	if len(sub) < len(scheme) || !strings.EqualFold(sub[:len(scheme)], scheme) {
		return nil, "", invalidSVID(authn.ReasonUnknownTrustDomain, "token subject is not a SPIFFE ID")
	}
	td, _, err := ParseWorkloadID(sub)
	if err != nil {
		return nil, "", authnint.NewError(string(authn.CodeInvalidToken), string(authn.ReasonSubject), true, err)
	}
	return header, td, nil
}

func decodeJWTObject(seg string) (map[string]json.RawMessage, error) {
	raw, jwtShaped, err := jwtpeek.DecodeStrictSegment(seg)
	if err != nil {
		return nil, malformedSVID(err, jwtShaped)
	}
	obj, err := jwtpeek.DecodeObject(raw)
	if err != nil {
		return nil, malformedSVID(err, false)
	}
	return obj, nil
}

func jwtString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func (v *JWTVerifier) checkJWTHeader(header map[string]json.RawMessage) error {
	if !slices.Contains(v.algs, jwtString(header["alg"])) {
		return invalidSVID(authn.ReasonUnsupportedAlg, "JWT-SVID alg is not in the allow-list")
	}
	if _, ok := header["crit"]; ok {
		return invalidSVID(authn.ReasonCriticalHeader, "JWT-SVID header carries an unsupported crit member")
	}
	for name := range header {
		switch name {
		case "alg", "kid", "typ":
		default:
			return invalidSVID(authn.ReasonMalformed, "JWT-SVID header carries an unsupported member")
		}
	}
	if raw, ok := header["typ"]; ok {
		if typ := jwtString(raw); typ != typeJWT && typ != typeJOSE {
			return invalidSVID(authn.ReasonTokenType, "JWT-SVID typ must be JWT or JOSE")
		}
	}
	if jwtString(header["kid"]) == "" {
		return invalidSVID(authn.ReasonUnknownKID, "JWT-SVID header requires a non-empty kid")
	}
	return nil
}

var (
	errJWTAudience = errors.New("JWT-SVID must carry exactly one audience")
	errJWTSubject  = errors.New("verified JWT-SVID subject does not match the trust domain")
	errJWTLifetime = errors.New("JWT-SVID expiration exceeds the remaining lifetime limit or is out of range")
)

// The first shared Check is the SPIFFE gate: it reads only verified claims and
// runs before any caller Check, which keeps shared copy, panic and error handling.
func jwtProfileCheck(trustDomain string, allowMultiple bool, maxRemaining time.Duration) authn.CheckFunc {
	return func(claims map[string]any, now time.Time) error {
		// The shared lifetime policy truncates exp to seconds. Use the same
		// fractional conversion as authn.Principal.Expiry instead, without leeway.
		if maxRemaining > 0 {
			exp, ok := claims["exp"].(float64)
			expiry, inRange := jwtpeek.NumericDate(exp)
			if !ok || !inRange || expiry.After(now.Add(maxRemaining)) {
				return errJWTLifetime
			}
		}
		// Shared audience validation has already checked the claim's type and values.
		if aud, ok := claims["aud"].([]any); !allowMultiple && ok && len(aud) != 1 {
			return errJWTAudience
		}
		// Routing already parsed the same signed sub, so this cannot fail today.
		// It is kept as defense in depth: the verified claims, not the peek,
		// must bind the token to the trust domain whose bundle verified it.
		sub, _ := claims["sub"].(string)
		td, _, err := ParseWorkloadID(sub)
		if err != nil || td != trustDomain {
			return errJWTSubject
		}
		return nil
	}
}

func jwtValidationError(err error) error {
	var e *authn.Error
	if !errors.As(err, &e) {
		return err
	}
	switch e.Reason { //nolint:exhaustive // Only SPIFFE-specific overrides; other reasons pass through.
	case authn.ReasonCheck:
		switch {
		case errors.Is(e, errJWTAudience):
			return authnint.NewError(string(authn.CodeInvalidToken), string(authn.ReasonAudience), true, errJWTAudience)
		case errors.Is(e, errJWTSubject):
			return authnint.NewError(string(authn.CodeInvalidToken), string(authn.ReasonSubject), true, errJWTSubject)
		case errors.Is(e, errJWTLifetime):
			return authnint.NewError(string(authn.CodeInvalidToken), string(authn.ReasonLifetime), true, errJWTLifetime)
		}
	case authn.ReasonUnknownKID:
		// The underlying provider miss interpolates the untrusted kid.
		return invalidSVID(authn.ReasonUnknownKID, "no JWT-SVID bundle key matches the header kid")
	case authn.ReasonMalformed:
		// The token already passed the strict header and payload peek. Neither
		// expose parser detail nor send it down an opaque-token fallback.
		return invalidSVID(authn.ReasonMalformed, "malformed JWT-SVID")
	default:
	}
	return err
}

func invalidSVID(reason authn.Reason, detail string) error {
	return authnint.NewError(string(authn.CodeInvalidToken), string(reason), true, errors.New(detail))
}

func malformedSVID(err error, notOpaque bool) error {
	return authnint.NewError(string(authn.CodeInvalidToken), string(authn.ReasonMalformed), notOpaque, err)
}

type bundleKeyProvider struct{ source BundleSource }

func (p bundleKeyProvider) PublicKeys(ctx context.Context) ([]authn.PublicKey, error) {
	bundle, err := p.source.Bundle(ctx)
	if errors.Is(err, ErrBundleStale) {
		return nil, authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonKeysStale), true,
			fmt.Errorf("JWT-SVID bundle is stale: %w", err))
	}
	if err != nil {
		return nil, authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonKeysUnavailable), true,
			fmt.Errorf("JWT-SVID bundle is unavailable: %w", err))
	}
	// Never give the shared verifier a wildcard kid, and don't edit the snapshot.
	keys := make([]authn.PublicKey, 0, len(bundle.JWTAuthorities))
	for _, key := range bundle.JWTAuthorities {
		if hasJWTKeyAndID(key) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}
