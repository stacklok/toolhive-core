// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stacklok/toolhive-core/networking"
)

const (
	// maxParallelBuilds bounds how many validators NewTrustSet builds at once.
	maxParallelBuilds = 16
	// maxTrustIDLength bounds Trust.ID, which reaches logs and errors.
	maxTrustIDLength = 256
	// maxQuoted bounds how many bytes of an attacker-supplied value reach an
	// error message.
	maxQuoted = 64
)

// Trust is one issuer a TrustSet accepts tokens from.
type Trust struct {
	// ID names the trust in errors. Required and unique within the set.
	ID string
	// Config verifies the issuer's tokens exactly as a Validator built from it
	// would: keys, algorithms, leeway and acceptance policy. Config.Issuer is
	// required; it is the value the token's `iss` must equal.
	Config Config
	// NotAfter, when set, is when the data the trust was built from goes
	// stale. From then on its tokens fail with CodeUnavailable and
	// ReasonTrustStale; they never fall through to another trust.
	NotAfter time.Time
	// Tag is returned unchanged in Principal.Trust, so a caller can attach its
	// own identifiers or policy to the trust that verified a token.
	Tag any
}

// ErrTrustUnavailable marks a TrustError for a trust that failed to build for
// a reason that may pass, such as its issuer or key set being unreachable.
// Unlike any other TrustError, such a trust is in the set, as a placeholder:
// Verify answers its tokens with CodeUnavailable and ReasonKeysUnavailable,
// not ReasonUnknownIssuer. The set never retries a placeholder; build a new
// set to try again. For a TrustError te returned by NewTrustSet, use
// errors.Is(&te, ErrTrustUnavailable).
var ErrTrustUnavailable = errors.New("authn: trust unavailable")

// TrustError reports a trust that failed to build, and why. A TrustError that
// wraps ErrTrustUnavailable is installed in the set as a placeholder; any other
// is not installed.
type TrustError struct {
	ID  string
	Err error
}

func (e *TrustError) Error() string { return fmt.Sprintf("authn: trust %q: %v", e.ID, e.Err) }

// Unwrap returns the cause.
func (e *TrustError) Unwrap() error { return e.Err }

// TrustSet verifies tokens from several issuers. It routes a token to the
// trust whose Config.Issuer equals the token's `iss`, then verifies and
// accepts it with that trust's Config alone. There is no fallthrough to
// another trust.
//
// A TrustSet is immutable. To change the trusts, build a new set and swap it
// in (for example with atomic.Pointer), then Close the old one. Verify is
// safe for concurrent use.
type TrustSet struct {
	clock  func() time.Time
	routes map[string]*trustEntry
	cancel context.CancelFunc
	closed atomic.Bool
	once   sync.Once
}

type trustEntry struct {
	ref      TrustRef
	v        *Validator
	notAfter time.Time
	// unavailable marks a placeholder: the trust failed to build for a
	// transient reason and has no validator. Verify answers its tokens with
	// CodeUnavailable and ReasonKeysUnavailable and makes no request.
	unavailable bool
}

// SetOption configures a TrustSet.
type SetOption func(*setConfig)

type setConfig struct {
	clock        func() time.Time
	reserved     map[string]bool
	providerOnly bool
}

// WithClock sets the clock Verify reads once per token. The default is
// time.Now.
func WithClock(clock func() time.Time) SetOption {
	return func(c *setConfig) { c.clock = clock }
}

// WithReservedIssuers refuses every trust whose Config.Issuer, with trailing
// slashes removed, equals one of issuers with trailing slashes removed. The
// comparison is otherwise exact. Calls accumulate. A set fed from external
// data uses it with the issuers of another set, so that a trust cannot take
// over one of them, for example https://idp as https://idp/.
func WithReservedIssuers(issuers ...string) SetOption {
	return func(c *setConfig) {
		if c.reserved == nil {
			c.reserved = map[string]bool{}
		}
		for _, iss := range issuers {
			c.reserved[strings.TrimRight(iss, "/")] = true
		}
	}
}

// WithProviderOnly refuses every trust whose Config.ProviderOnly is false. A
// set whose keys are fetched elsewhere uses it to guarantee that no trust in
// it does discovery or a JWKS fetch.
func WithProviderOnly() SetOption {
	return func(c *setConfig) { c.providerOnly = true }
}

// NewTrustSet validates the trusts, builds a validator for each valid one and
// returns a set holding every trust that built. Each trust that failed is
// reported in the returned errors, in input order, so a caller that needs every
// trust treats any error as fatal.
//
// A trust whose build fails for a reason that may pass is kept in the set as a
// placeholder. The same rule applies to both OIDC discovery and the first JWKS
// fetch: a network error, a DNS error, a timeout, a cancelled or expired ctx, a
// TLS alert sent by the server, or an HTTP status of 5xx, 408 or 429 is
// transient. Verify answers the tokens of a placeholder with CodeUnavailable
// and ReasonKeysUnavailable, which carries the default retry hint, so it is a
// 503 with Retry-After. Its TrustError wraps ErrTrustUnavailable and the cause.
// A caller that wants to start while an issuer is down checks
// errors.Is(&te, ErrTrustUnavailable) on each TrustError and builds a new set
// later. Callers should alert on placeholders that persist across rebuilds
// (for example, a typo in a hostname that keeps failing DNS). The set never
// retries a placeholder, and a placeholder makes no request when Verify runs.
//
// Every other failure leaves the trust out of the set, so its tokens get
// ReasonUnknownIssuer from Verify. These are the refusals below, a bad
// discovery document, a JWKS body that does not parse, an HTTP 4xx other than
// 408 and 429, a TLS certificate error, a refusal by the egress policy (a
// private address or a refused redirect), and any other error not known to be
// transient. A ProviderOnly trust does no I/O, so it is never a placeholder.
//
// A trust is refused when its ID is empty, too long or has control
// characters; when its Config is invalid or has no Issuer; when
// WithReservedIssuers reserves its issuer or WithProviderOnly requires a
// ProviderOnly Config it lacks; and when its ID, or its issuer with trailing
// slashes removed, is shared with another trust that was not refused for one
// of these reasons. A shared ID or issuer refuses every trust that shares it,
// since there is no rule for which one is meant, so an invalid trust never
// keeps a valid one of the same issuer out.
//
// Routing and the shared-issuer check are byte-exact apart from trailing
// slashes: there is no case or default-port normalisation. Because every copy
// of a shared issuer is refused, a feed that lets one party register a
// colliding issuer lets that party deny service to another trust. Such a feed
// must reject collisions when trusts are registered.
//
// ctx bounds construction, including discovery and the first JWKS fetch.
// Trusts build in parallel with bounded concurrency; for each trust, discovery
// (which retries transient failures with exponential backoff) and the first
// JWKS fetch run in sequence, each bounded by an internal per-stage timeout so
// a hanging endpoint cannot block indefinitely. A caller that must start fast
// passes a ctx with a short deadline; once ctx has expired, every trust
// without a KeyProvider normally becomes a placeholder. The validators'
// background JWKS refresh lives until Close. A set whose trusts are all
// ProviderOnly holds no goroutines and needs no Close.
func NewTrustSet(ctx context.Context, trusts []Trust, opts ...SetOption) (*TrustSet, []TrustError) {
	sc := setConfig{clock: time.Now}
	for _, o := range opts {
		o(&sc)
	}
	// The lifetime context does not derive from ctx: ctx bounds construction
	// only, and a set built per poll must not register a child on a
	// long-lived caller context each time.
	lifetime, cancel := context.WithCancel(context.Background())
	s := &TrustSet{clock: sc.clock, routes: map[string]*trustEntry{}, cancel: cancel}

	errs := make([]error, len(trusts))
	cfgs := make([]Config, len(trusts))
	for i, t := range trusts {
		cfgs[i], errs[i] = validateTrust(t)
		if errs[i] == nil {
			errs[i] = sc.refuse(t)
		}
	}
	refuseShared(trusts, errs, "ID", func(t Trust) string { return t.ID })
	refuseShared(trusts, errs, "issuer", func(t Trust) string { return strings.TrimRight(t.Config.Issuer, "/") })

	built := make([]*Validator, len(trusts))
	buildFailed := make([]bool, len(trusts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParallelBuilds)
	for i := range trusts {
		if errs[i] != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			built[i], errs[i] = newValidator(lifetime, ctx, cfgs[i])
			buildFailed[i] = errs[i] != nil
		}()
	}
	wg.Wait()

	var report []TrustError
	for i, t := range trusts {
		ref := TrustRef{ID: t.ID, Issuer: t.Config.Issuer, Tag: t.Tag}
		if errs[i] != nil {
			// Only a build error can make a placeholder: every earlier
			// refusal is permanent.
			placeholder := buildFailed[i] && isTransientBuild(errs[i])
			err := errs[i]
			if placeholder {
				err = fmt.Errorf("%w: %w", ErrTrustUnavailable, err)
			}
			report = append(report, TrustError{ID: t.ID, Err: err})
			if placeholder {
				s.routes[t.Config.Issuer] = &trustEntry{
					ref:         ref,
					unavailable: true,
					notAfter:    t.NotAfter,
				}
			}
			continue
		}
		built[i].policy.trustID = t.ID
		built[i].trustRef = ref
		s.routes[t.Config.Issuer] = &trustEntry{
			ref:      ref,
			v:        built[i],
			notAfter: t.NotAfter,
		}
	}
	return s, report
}

// refuse applies the set's own rules to a trust that passed validateTrust.
func (c *setConfig) refuse(t Trust) error {
	if c.reserved[strings.TrimRight(t.Config.Issuer, "/")] {
		return fmt.Errorf("authn: issuer %s is reserved", quoteUntrusted(t.Config.Issuer))
	}
	if c.providerOnly && !t.Config.ProviderOnly {
		return fmt.Errorf("authn: issuer %s: the set accepts only ProviderOnly trusts", quoteUntrusted(t.Config.Issuer))
	}
	return nil
}

// validateTrust checks one trust without I/O and returns its validated Config.
func validateTrust(t Trust) (Config, error) {
	switch {
	case t.ID == "":
		return Config{}, errors.New("authn: trust ID must not be empty")
	case len(t.ID) > maxTrustIDLength:
		return Config{}, fmt.Errorf("authn: trust ID is %d bytes, over the %d byte limit", len(t.ID), maxTrustIDLength)
	case strings.IndexFunc(t.ID, unicode.IsControl) >= 0:
		return Config{}, errors.New("authn: trust ID must not contain control characters")
	case t.Config.Issuer == "":
		return Config{}, errors.New("authn: trust config needs an issuer")
	}
	return ValidateConfig(t.Config)
}

// refuseShared sets an error on every still-valid trust whose key is shared
// with another still-valid trust.
func refuseShared(trusts []Trust, errs []error, what string, key func(Trust) string) {
	count := map[string]int{}
	for i, t := range trusts {
		if errs[i] == nil {
			count[key(t)]++
		}
	}
	for i, t := range trusts {
		if errs[i] == nil && count[key(t)] > 1 {
			errs[i] = fmt.Errorf("authn: %s %s is used by more than one trust", what, quoteUntrusted(key(t)))
		}
	}
}

// Close stops the background JWKS refresh of every validator in the set. It
// does not wait for Verify calls already running; one that loses the race
// fails with CodeUnavailable, as does every Verify afterwards. It is
// idempotent.
func (s *TrustSet) Close() {
	s.once.Do(func() {
		s.closed.Store(true)
		s.cancel()
	})
}

// Verify verifies a bare JWT (no "Bearer " prefix; see ParseBearer) and returns
// the Principal, with Principal.Trust naming the trust that verified it. Every
// error is an *Error.
//
// A token that is not a JWT is CodeInvalidToken with ReasonMalformed, so
// PossiblyOpaque works. A JWT whose `iss` no trust routes is ReasonUnknownIssuer
// and no key is tried, so a caller can safely pass it to another verifier. The
// issuer peek decodes the payload before the chosen trust's alg gate runs, so
// a token with a disallowed alg and a payload that fails the strict checks is
// ReasonMalformed from Verify, while Validator.Validate reports
// ReasonUnsupportedAlg for it. No key material is used before either check. A
// trust past its NotAfter is CodeUnavailable with ReasonTrustStale, also when
// it is a placeholder. A token for a placeholder trust is CodeUnavailable with
// ReasonKeysUnavailable. Otherwise the result is what the trust's Validator
// would return. One clock reading serves every temporal check.
//
// Verify uses only the selected trust's [Config.ExpiredTokenAdmission]. If
// it calls [ExpiredTokenAdmission.Admit], the callback receives a principal
// with [Principal.Trust] already set. If Admit allows the token, Verify
// returns a principal with [Principal.AdmittedAfterExpiry] set.
//
// Only ReasonUnknownIssuer is safe to pass on to another verifier. Do not pass
// a token that failed with CodeUnavailable to another verifier: its issuer is
// known, and its trust is stale or its keys are not available.
func (s *TrustSet) Verify(ctx context.Context, raw string) (Principal, error) {
	if s.closed.Load() {
		return Principal{}, &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: errors.New("trust set is closed")}
	}
	iss, err := unverifiedIssuer(raw)
	if err != nil {
		return Principal{}, err
	}
	e, ok := s.routes[iss]
	if !ok {
		return Principal{}, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownIssuer,
			err: fmt.Errorf("no trust for issuer %s", quoteUntrusted(iss))}
	}
	now := s.clock()
	if !e.notAfter.IsZero() && !now.Before(e.notAfter) {
		return Principal{}, &Error{Code: CodeUnavailable, Reason: ReasonTrustStale,
			err: fmt.Errorf("trust %q is past its NotAfter %s", e.ref.ID, e.notAfter.UTC().Format(time.RFC3339))}
	}
	if e.unavailable {
		return Principal{}, unavailableError(e.ref.ID)
	}
	return e.v.validateAt(ctx, raw, now)
}

// unverifiedIssuer reads the `iss` claim from the unverified token, as a string
// only. The header and payload pass the same strict checks Validate applies
// (unverifiedAlg and unverifiedPayload), so a repeated `iss`, or any other
// repeated name, is refused before routing and no trust is chosen. The value
// is not trusted: it only picks the trust whose validator then verifies the
// token, including that the verified `iss` equals the trust's issuer. A
// missing or non-string `iss` returns "", which no trust routes.
func unverifiedIssuer(token string) (string, error) {
	malformed := func(err error) error {
		return &Error{Code: CodeInvalidToken, Reason: ReasonMalformed, err: err}
	}
	if token == "" {
		return "", malformed(errors.New("empty token"))
	}
	if len(token) > maxTokenLength {
		return "", malformed(fmt.Errorf("token length %d exceeds %d byte limit", len(token), maxTokenLength))
	}
	if _, hdrErr := unverifiedAlg(token); hdrErr != nil {
		return "", hdrErr
	}
	raw, payErr := unverifiedPayload(token)
	if payErr != nil {
		return "", payErr
	}
	// A map keeps the match on "iss" exact: decoding into a struct would also
	// match "ISS" and let it override "iss".
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", malformed(fmt.Errorf("failed to parse payload JSON: %w", err))
	}
	var iss string
	if json.Unmarshal(claims["iss"], &iss) != nil {
		return "", nil
	}
	return iss, nil
}

// retryableStatus reports whether an HTTP status means "try again later".
func retryableStatus(code int) bool {
	return code >= 500 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests
}

// isTransientBuild reports whether a validator construction error may pass on
// a later attempt. The same rule applies to OIDC discovery and the first JWKS
// fetch: a refusal by the egress policy, a bad discovery document, an
// unparseable JWKS body, a TLS certificate error, a non-retryable HTTP status
// and any error not recognised as transient are permanent.
//
// Go reports a TLS alert sent by the server, such as a demand for a client
// certificate or no common TLS version, as a *net.OpError, so it is treated as
// transient here.
func isTransientBuild(err error) bool {
	var status *httpStatusError
	var redirect *errRedirectRefused
	switch {
	// Keep the egress-policy sentinels ahead of the *net.OpError check below:
	// the private-IP dialer wraps networking.ErrPrivateIPAddress inside a
	// *net.OpError, so reordering would misclassify it as transient.
	case err == nil,
		errors.Is(err, errDiscoveryNotTransient),
		errors.Is(err, networking.ErrPrivateIPAddress),
		errors.Is(err, networking.ErrRedirectRefused),
		errors.As(err, &redirect):
		return false
	case errors.As(err, &status):
		return retryableStatus(status.code)
	case errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, context.Canceled):
		return true
	}
	// net/http wraps a connection closed before the response in *url.Error.
	// EOF from parsing a response body is not wrapped and stays permanent.
	var urlErr *url.Error
	if errors.As(err, &urlErr) && (errors.Is(urlErr.Err, io.EOF) || errors.Is(urlErr.Err, io.ErrUnexpectedEOF)) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	var dnsErr *net.DNSError
	return errors.As(err, &opErr) || errors.As(err, &dnsErr)
}

// unavailableError is Verify's answer for a placeholder trust. It names the
// trust only, never the build error.
func unavailableError(id string) *Error {
	return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
		err: fmt.Errorf("trust %q is unavailable: it failed to build", id)}
}

// quoteUntrusted renders an attacker-supplied value for an error message:
// truncated to maxQuoted bytes and quoted, so control characters and line
// breaks cannot forge log lines.
func quoteUntrusted(s string) string {
	if len(s) <= maxQuoted {
		return strconv.Quote(s)
	}
	cut := maxQuoted
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.Quote(s[:cut]) + "...(truncated)"
}
