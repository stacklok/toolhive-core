// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// defaultClientClaims is the backing list for DefaultClientClaims.
var defaultClientClaims = []string{"client_id", "cid"}

var (
	// ErrNoClient reports that none of the client claims read holds a non-empty
	// string.
	ErrNoClient = errors.New("token carries no client identifier")

	// ErrClientConflict reports that two client claims hold different values.
	ErrClientConflict = errors.New("token client claims disagree")

	// ErrClientNotAllowed reports that the token's client is not in the allowed
	// set of a RequireClient check.
	ErrClientNotAllowed = errors.New("token client is not allowed")
)

// DefaultClientClaims returns the claim names ClientID reads when it is given
// no names: client_id and cid, in that order. Each call returns a new slice
// that the caller may change.
func DefaultClientClaims() []string {
	return slices.Clone(defaultClientClaims)
}

// maxClientIDLength bounds a single allowed client ID. It matches the audience
// limit because client IDs are the same kind of short identifier.
const maxClientIDLength = maxAudienceLength

// errNilClientCheck reports a call on a nil *ClientCheck. Without it, a caller
// that ignored the RequireClient error would panic on first use.
var errNilClientCheck = errors.New("authn: nil ClientCheck; check the RequireClient error")

// ClientID returns the client identifier a token carries in the claims named
// by claimNames, or in DefaultClientClaims when no names are given. Claim
// names and client IDs are compared exactly, without case folding.
//
// Only a non-empty string value counts. An absent, empty or non-string value
// is treated as missing and is never converted to a string. All counted
// values must be equal; otherwise the error wraps ErrClientConflict. When no
// value counts, the error wraps ErrNoClient. A name that is empty, contains a
// control character or is repeated is a plain error that wraps neither.
//
// A caller must never treat a missing or conflicting client as "no
// restriction". When a RequireClient check is in use, read the client after
// Validate with ClientCheck.ClientID, so the claims read are the claims
// checked.
func ClientID(claims map[string]any, claimNames ...string) (string, error) {
	if len(claimNames) == 0 {
		claimNames = defaultClientClaims
	}
	if err := validateClientClaimNames(claimNames); err != nil {
		return "", err
	}
	return clientID(claims, claimNames)
}

// clientID is ClientID for claim names that have already been validated.
func clientID(claims map[string]any, names []string) (string, error) {
	var id, from string
	for _, name := range names {
		v, ok := claims[name].(string)
		if !ok || v == "" {
			continue
		}
		if from == "" {
			id, from = v, name
			continue
		}
		if v != id {
			return "", fmt.Errorf("%w: claim %q is %s but claim %q is %s",
				ErrClientConflict, from, quoteUntrusted(id), name, quoteUntrusted(v))
		}
	}
	if from == "" {
		return "", fmt.Errorf("%w: claims read: %s", ErrNoClient, strings.Join(quotedNames(names), ", "))
	}
	return id, nil
}

func quotedNames(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	return out
}

func validateClientClaimNames(names []string) error {
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		if n == "" {
			return errors.New("authn: client claim name must not be empty")
		}
		if strings.ContainsFunc(n, unicode.IsControl) {
			return fmt.Errorf("authn: client claim name %q contains a control character", n)
		}
		if _, dup := seen[n]; dup {
			return fmt.Errorf("authn: client claim name %q is repeated", n)
		}
		seen[n] = struct{}{}
	}
	return nil
}

// ClientCheck is a Check that accepts a token only when its client is one of
// an allowed set. Build one with RequireClient. A ClientCheck is immutable and
// safe for concurrent use.
//
// It also reads the client with ClientID, from the same claims the check
// uses, so the client the application logs or acts on is the client that was
// authorized.
//
// The zero value has no claim names and refuses every token with ErrNoClient.
// Methods on a nil *ClientCheck return an error instead of panicking, and the
// Check method refuses every token.
type ClientCheck struct {
	names   []string
	allowed map[string]struct{}
}

var _ Check = (*ClientCheck)(nil)

// RequireClient returns a ClientCheck that accepts a token only when its
// client, as read by ClientID from claimNames (DefaultClientClaims when none
// are given), is one of allowed. Clients are compared exactly, without case
// folding.
//
// It returns a nil *ClientCheck and an error when claimNames are invalid (see
// ClientID), when allowed is empty, or when an allowed entry is empty, has
// leading or trailing whitespace, is longer than the client ID length limit
// (1 KiB), contains a control character or is repeated. Check the error
// first: a nil result added to Config.Checks is not caught by the nil test in
// config validation. Both slices are copied, so later changes to them have no
// effect. An empty allowed list never means "allow all" or "allow none".
//
// The Check returns the ClientID error unchanged, so a missing or conflicting
// client wraps ErrNoClient or ErrClientConflict. Any other client gives an
// error that wraps ErrClientNotAllowed and quotes the client, not the allowed
// list. Validate reports these refusals as ReasonCheck, and errors.Is reaches
// the sentinels, except on an already-expired token evaluated under
// [Config.ExpiredTokenAdmission], which keeps the original [ReasonExpired]
// error. A caller that must exempt some tokens, for example delegated
// tokens carrying act, wraps the returned check in a CheckFunc.
//
// Checks in Config.Checks are combined with AND: Validate stops at the first
// one that fails. Two RequireClient checks in one list therefore narrow
// access, because a token must pass both. To allow several clients, put them
// all in one allowed list. To allow different clients per issuer, set a
// separate check on each Trust.
//
// Microsoft Entra ID tokens carry client IDs (GUIDs) in lowercase, but the
// Azure portal often shows them in uppercase. Comparison is exact, so write
// allowed entries in the case the token carries.
func RequireClient(allowed []string, claimNames ...string) (*ClientCheck, error) {
	names := claimNames
	if len(names) == 0 {
		names = defaultClientClaims
	}
	if err := validateClientClaimNames(names); err != nil {
		return nil, err
	}
	if len(allowed) == 0 {
		return nil, errors.New("authn: at least one allowed client is required")
	}
	set := make(map[string]struct{}, len(allowed))
	for _, c := range allowed {
		if err := validateAllowedClient(c); err != nil {
			return nil, err
		}
		if _, dup := set[c]; dup {
			return nil, fmt.Errorf("authn: allowed client %q is repeated", c)
		}
		set[c] = struct{}{}
	}
	return &ClientCheck{names: slices.Clone(names), allowed: set}, nil
}

// Check implements Check. It refuses a token whose client is missing,
// conflicting or not allowed, and every token when c is nil.
func (c *ClientCheck) Check(claims map[string]any, _ time.Time) error {
	id, err := c.ClientID(claims)
	if err != nil {
		return err
	}
	if _, ok := c.allowed[id]; !ok {
		return fmt.Errorf("%w: %s", ErrClientNotAllowed, quoteUntrusted(id))
	}
	return nil
}

// ClientID returns the client identifier in claims, read from the claims this
// check reads, with the rules of the package-level ClientID. It does not test
// the allowed set. Use it on Principal.Claims after Validate. It returns an
// error when c is nil.
func (c *ClientCheck) ClientID(claims map[string]any) (string, error) {
	if c == nil {
		return "", errNilClientCheck
	}
	return clientID(claims, c.names)
}

func validateAllowedClient(c string) error {
	if c == "" {
		return errors.New("authn: allowed client must not be empty")
	}
	if c != strings.TrimSpace(c) {
		return fmt.Errorf("authn: allowed client %q must not have leading or trailing whitespace", c)
	}
	if len(c) > maxClientIDLength {
		return fmt.Errorf("authn: allowed client length %d exceeds %d byte limit", len(c), maxClientIDLength)
	}
	if strings.ContainsFunc(c, unicode.IsControl) {
		return fmt.Errorf("authn: allowed client %q contains a control character", c)
	}
	return nil
}
