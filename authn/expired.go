// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ExpiredTokenAdmission lets an otherwise valid token be admitted after it
// fails the expiration check. The caller supplies a policy for allowing an
// existing operation to continue. Leave [Config.ExpiredTokenAdmission] nil
// to reject expired tokens once the clock-skew tolerance ends.
//
// Do not share a [Validator] or [TrustSet] configured with this policy with
// code that ignores [Principal.AdmittedAfterExpiry].
type ExpiredTokenAdmission struct {
	// MaxAge is measured from the token's effective exp (truncated to whole
	// seconds, matching normal expiration validation), not from the end of the
	// clock-skew tolerance. At exp + MaxAge or later, the token is refused
	// without calling Admit. MaxAge must be positive and greater than the
	// effective [Config.Leeway].
	//
	// An otherwise valid token within Leeway passes normally. Its
	// [Principal.AdmittedAfterExpiry] is zero and Admit is not called. Set
	// [Config.DisableLeeway] to true to apply the policy starting at exp.
	MaxAge time.Duration

	// Admit is required and must be safe for concurrent use. It runs only
	// after the signature and every check other than expiration have passed,
	// including [Config.Checks]. If any of those checks fail on an expired
	// token, Admit is not called and validation returns the original
	// [ReasonExpired] error. Admit receives the caller's context and a
	// verified [Principal] with [Principal.AdmittedAfterExpiry] set and
	// [Principal.RawClaim] available. With a [TrustSet], [Principal.Trust]
	// identifies the selected trust.
	//
	// Return false if the context is canceled, the request is not a permitted
	// continuation, or a lookup fails. Match the existing operation by Trust
	// or Issuer together with Subject, and by jti if you track it. If
	// [Config.SubjectFallbackClaims] is set and fallback claims are not
	// guaranteed disjoint from `sub`, also include [Principal.SubjectClaim] in
	// the match key so a fallback token cannot match a `sub` operation with
	// the same string. Returning false or panicking rejects the token with
	// [ReasonExpired].
	Admit func(ctx context.Context, p Principal) bool
}

// validateExpiredTokenAdmission checks the admission policy after leeway defaulting.
func validateExpiredTokenAdmission(ea *ExpiredTokenAdmission, leeway time.Duration, disableLeeway bool) error {
	if ea == nil {
		return nil
	}
	if ea.MaxAge <= 0 {
		return fmt.Errorf("authn: expired_token_admission.max_age must be positive: %s", ea.MaxAge)
	}
	if ea.Admit == nil {
		return errors.New("authn: expired_token_admission.admit must not be nil")
	}
	effectiveLeeway := leeway
	if disableLeeway {
		effectiveLeeway = 0
	}
	if ea.MaxAge <= effectiveLeeway {
		return fmt.Errorf("authn: expired_token_admission.max_age (%s) must exceed the effective leeway (%s); "+
			"Leeway defaults to 60s, and DisableLeeway sets it to zero", ea.MaxAge, effectiveLeeway)
	}
	return nil
}

// admitExpired considers admission only after signature verification and a
// claim validation failure that includes expiration.
func (v *Validator) admitExpired(
	ctx context.Context, claims jwt.MapClaims, header map[string]any, payload []byte, source KeySource,
	now time.Time, origErr error,
) (Principal, error) {
	admission := v.cfg.ExpiredTokenAdmission
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return Principal{}, origErr
	}
	expTime := exp.UTC()
	if expTime.IsZero() || now.Before(expTime) || now.Sub(expTime) >= admission.MaxAge {
		return Principal{}, origErr
	}

	claimsWithoutExp := maps.Clone(claims)
	delete(claimsWithoutExp, "exp")
	if err := jwt.NewValidator(v.claimValidatorOptions(now, false)...).Validate(claimsWithoutExp); err != nil {
		return Principal{}, origErr
	}
	subject, subjectClaim, err := v.checkVerifiedClaims(claims)
	if err != nil {
		return Principal{}, origErr
	}
	if err := accept(&v.policy, claims, header, now); err != nil {
		return Principal{}, origErr
	}

	ver := v.verification(claims, source)
	candidate := buildPrincipal(claims, subject, subjectClaim, payload, v.trustRef, ver, expTime)
	admitted, panicked := callAdmit(ctx, admission.Admit, candidate)
	if panicked {
		var ae *Error
		detail := origErr
		if errors.As(origErr, &ae) && ae.err != nil {
			detail = ae.err
		}
		return Principal{}, &Error{Code: CodeInvalidToken, Reason: ReasonExpired,
			err: fmt.Errorf("expired token admission callback panicked: %w", detail)}
	}
	if !admitted {
		return Principal{}, origErr
	}
	// Give the caller fresh claims and scopes, independent of the callback.
	return buildPrincipal(claims, subject, subjectClaim, payload, v.trustRef, ver, expTime), nil
}

func callAdmit(ctx context.Context, admit func(context.Context, Principal) bool, p Principal) (admitted, panicked bool) {
	defer func() { _ = recover() }() // Never expose the panic value.
	panicked = true
	return admit(ctx, p), false
}
