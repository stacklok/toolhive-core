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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/stacklok/toolhive-core/authn/internal/jwtpeek"
	"github.com/stacklok/toolhive-core/networking"
)

const (
	// maxParallelBuilds bounds how many validators NewTrustSet builds at once.
	maxParallelBuilds = 16
	// maxTrustIDLength bounds Trust.ID, which reaches logs and errors.
	maxTrustIDLength = 256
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
// In NewTrustSet, unlike any other TrustError, such a trust is installed in
// the set as a placeholder: Verify answers its tokens with CodeUnavailable and
// ReasonKeysUnavailable, not ReasonUnknownIssuer. In RetryUnavailable, a
// failed trust remains a placeholder regardless of whether its TrustError
// wraps ErrTrustUnavailable. By default the set never retries a placeholder;
// call [TrustSet.RetryUnavailable] to retry placeholders without rebuilding
// healthy trusts, pass [WithUnavailableRetry] to retry a matched placeholder
// on Verify after a cooldown, or build a new set later. For a TrustError te
// returned by NewTrustSet or RetryUnavailable, use
// errors.Is(&te, ErrTrustUnavailable).
var ErrTrustUnavailable = errors.New("authn: trust unavailable")

// TrustError reports a trust that failed to build, and why. In NewTrustSet, a
// TrustError that wraps ErrTrustUnavailable is installed in the set as a
// placeholder and any other is not installed; in RetryUnavailable, a failed
// trust remains a placeholder regardless of whether its error wraps
// ErrTrustUnavailable.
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
// A TrustSet's trust list and healthy validators do not change. To add, remove
// or reconfigure trusts, build a new set and swap it in (for example with
// atomic.Pointer), then Close the old one. Unavailable placeholder trusts can
// be promoted in place via [TrustSet.RetryUnavailable] or [WithUnavailableRetry]
// without disturbing healthy trusts. Verify and RetryUnavailable are safe for
// concurrent use.
type TrustSet struct {
	clock         func() time.Time
	routes        map[string]*trustEntry
	placeholders  []*trustEntry
	lifetime      context.Context
	cancel        context.CancelFunc
	closed        atomic.Bool
	once          sync.Once
	retryCooldown time.Duration
}

type trustEntry struct {
	ref      TrustRef
	v        atomic.Pointer[Validator]
	notAfter time.Time
	// algs is the effective algorithm allowlist for placeholder entries so
	// Verify enforces the algorithm gate before initiating recovery.
	algs []string

	// retrySem is a 1-buffered channel acting as a context-aware lock guarding
	// cfg and lastAttempt for entries installed as unavailable placeholders.
	// Once v is populated these fields are no longer used.
	retrySem    chan struct{}
	cfg         Config
	lastAttempt time.Time
}

// SetOption configures a TrustSet.
type SetOption func(*setConfig)

type setConfig struct {
	clock         func() time.Time
	reserved      map[string]bool
	providerOnly  bool
	retryCooldown time.Duration
}

// WithClock sets the clock Verify reads for temporal checks (once per token on
// the normal path, and again after an automatic placeholder rebuild). The
// default is time.Now. Internal TrustSet workers serialize calls to a custom
// clock, so callers only need to synchronize mutations to state that clock
// reads if they race with Verify, RetryUnavailable, or [WithUnavailableRetry]
// background rebuilds.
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

// WithUnavailableRetry lets Verify attempt to build an unavailable placeholder
// trust when a token routes to it and at least cooldown has elapsed since that
// trust's previous build attempt. A non-positive cooldown disables automatic
// retries (the default).
//
// At most one rebuild runs at a time per placeholder: concurrent Verify calls
// for the same placeholder fail fast with CodeUnavailable rather than queuing
// behind the rebuild. The rebuild runs against the TrustSet's lifetime context
// bounded by a 30s construction timeout so an early client disconnect cannot
// abort it or exhaust the cooldown, while the triggering Verify waits for the
// rebuild or until its own ctx is canceled. If the rebuild succeeds, the
// validator is installed without disturbing healthy trusts and Verify validates
// the token with it. If the rebuild fails, the entry remains a placeholder and
// its cooldown resets.
//
// Because routing uses the unverified `iss` claim before signature
// verification, choose a cooldown long enough to bound upstream discovery and
// JWKS requests under untrusted traffic, and pass a ctx with a request deadline
// to Verify so a hung issuer cannot hold the triggering request for the full
// 30s construction timeout.
func WithUnavailableRetry(cooldown time.Duration) SetOption {
	return func(c *setConfig) {
		if cooldown > 0 {
			c.retryCooldown = cooldown
		} else {
			c.retryCooldown = 0
		}
	}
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
// errors.Is(&te, ErrTrustUnavailable) on each TrustError and either retries
// placeholders via [TrustSet.RetryUnavailable] or [WithUnavailableRetry], or
// builds a new set later. Callers should alert on placeholders that persist
// across retries (for example, a typo in a hostname that keeps failing DNS).
// By default the set never retries a placeholder, and a placeholder makes no
// request when Verify runs.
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
	var sc setConfig
	for _, o := range opts {
		o(&sc)
	}
	clock := time.Now
	if sc.clock != nil {
		var clockMu sync.Mutex
		custom := sc.clock
		clock = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return custom()
		}
	}
	// The lifetime context does not derive from ctx: ctx bounds construction
	// only, and a set built per poll must not register a child on a
	// long-lived caller context each time.
	lifetime, cancel := context.WithCancel(context.Background())
	s := &TrustSet{
		clock:         clock,
		routes:        map[string]*trustEntry{},
		lifetime:      lifetime,
		cancel:        cancel,
		retryCooldown: sc.retryCooldown,
	}

	preCanceled := ctx.Err() != nil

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

	var buildClock func() time.Time
	if s.retryCooldown > 0 {
		buildClock = s.clock
	}
	built, buildFailed, attemptedAt := buildTrustValidators(lifetime, ctx, cfgs, errs, buildClock)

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
				entry := newPlaceholderEntry(ref, t.NotAfter, cfgs[i])
				if !preCanceled {
					entry.lastAttempt = attemptedAt[i]
				}
				s.routes[t.Config.Issuer] = entry
				s.placeholders = append(s.placeholders, entry)
			}
			continue
		}
		built[i].policy.trustID = t.ID
		built[i].trustRef = ref
		entry := &trustEntry{
			ref:      ref,
			notAfter: t.NotAfter,
		}
		entry.v.Store(built[i])
		s.routes[t.Config.Issuer] = entry
	}
	return s, report
}

// buildTrustValidators builds a validator for each statically valid trust in
// parallel with bounded concurrency. Trusts that require network construction
// I/O are short-circuited synchronously when ctx is already done so no
// transport is touched. Each failed build records its own completion time via
// clock so an unrelated slow trust cannot delay a fast-failing placeholder's
// retry cooldown.
func buildTrustValidators(
	lifetime, ctx context.Context, cfgs []Config, errs []error, clock func() time.Time,
) (built []*Validator, buildFailed []bool, attemptedAt []time.Time) {
	built = make([]*Validator, len(cfgs))
	buildFailed = make([]bool, len(cfgs))
	attemptedAt = make([]time.Time, len(cfgs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParallelBuilds)
	for i := range cfgs {
		if errs[i] != nil {
			continue
		}
		if !cfgs[i].ProviderOnly && cfgs[i].KeyProvider == nil {
			if err := acquireSem(ctx, sem); err != nil {
				errs[i] = err
				buildFailed[i] = true
				continue
			}
		} else {
			sem <- struct{}{}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			built[i], errs[i] = newValidator(lifetime, ctx, cfgs[i], false)
			if errs[i] != nil {
				buildFailed[i] = true
				if clock != nil {
					attemptedAt[i] = clock()
				}
			}
		}()
	}
	wg.Wait()
	return built, buildFailed, attemptedAt
}

func newPlaceholderEntry(ref TrustRef, notAfter time.Time, cfg Config) *trustEntry {
	algs := slices.Clone(cfg.Algs)
	if len(algs) == 0 {
		algs = DefaultAlgs()
	}
	return &trustEntry{
		ref:      ref,
		notAfter: notAfter,
		algs:     algs,
		retrySem: make(chan struct{}, 1),
		cfg:      cfg,
	}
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
		for _, e := range s.routes {
			if v := e.v.Load(); v != nil {
				v.Close()
			}
		}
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
// it is a placeholder. For a placeholder trust, tokens whose `alg` is not in
// the trust's allowlist are rejected with ReasonUnsupportedAlg without
// attempting recovery; other tokens fail with CodeUnavailable and
// ReasonKeysUnavailable unless [WithUnavailableRetry] rebuilds the trust.
// Otherwise the result is what the trust's Validator would return. One clock
// reading serves every temporal check on the normal path; when
// [WithUnavailableRetry] rebuilds a placeholder, Verify takes a fresh reading
// after recovery to recheck NotAfter and validate the token's temporal claims.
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
	iss, alg, err := unverifiedIssuer(raw)
	if err != nil {
		return Principal{}, err
	}
	e, ok := s.routes[iss]
	if !ok {
		return Principal{}, &Error{Code: CodeInvalidToken, Reason: ReasonUnknownIssuer,
			err: fmt.Errorf("no trust for issuer %s", quoteUntrusted(iss))}
	}
	now := s.clock()
	if err := e.checkFresh(now); err != nil {
		return Principal{}, err
	}
	v := e.v.Load()
	if v == nil {
		v, now, err = s.resolvePlaceholder(ctx, e, alg, now)
		if err != nil {
			return Principal{}, err
		}
	}
	return v.validateAt(ctx, raw, now)
}

func (e *trustEntry) checkFresh(now time.Time) error {
	if !e.notAfter.IsZero() && !now.Before(e.notAfter) {
		return &Error{Code: CodeUnavailable, Reason: ReasonTrustStale,
			err: fmt.Errorf("trust %q is past its NotAfter %s", e.ref.ID, e.notAfter.UTC().Format(time.RFC3339))}
	}
	return nil
}

// resolvePlaceholder enforces the placeholder's algorithm gate before any
// automatic recovery, and rechecks NotAfter with a fresh clock reading if a
// rebuild succeeds.
func (s *TrustSet) resolvePlaceholder(
	ctx context.Context, e *trustEntry, alg string, now time.Time,
) (*Validator, time.Time, error) {
	if !slices.Contains(e.algs, alg) {
		return nil, time.Time{}, &Error{Code: CodeInvalidToken, Reason: ReasonUnsupportedAlg,
			err: errors.New("token alg is not in the allow-list")}
	}
	if s.retryCooldown <= 0 {
		return nil, time.Time{}, unavailableError(e.ref.ID)
	}
	v := s.tryRebuildOnVerify(ctx, e, now)
	if v == nil {
		return nil, time.Time{}, unavailableError(e.ref.ID)
	}
	now = s.clock()
	if err := e.checkFresh(now); err != nil {
		return nil, time.Time{}, err
	}
	return v, now, nil
}

// RetryUnavailable attempts to build every placeholder trust in the set that
// is still unavailable, without disturbing healthy trusts. It ignores any
// [WithUnavailableRetry] cooldown and returns a []TrustError (in input order)
// for placeholders that remain unavailable.
//
// Each successful build installs its validator into the set and ties its
// background JWKS refresh to the set's lifetime (stopped by Close). A
// placeholder whose retry fails stays a placeholder so its tokens continue to
// return CodeUnavailable rather than ReasonUnknownIssuer; its TrustError wraps
// [ErrTrustUnavailable] only when the failure is transient, so callers can
// alert on permanent errors. A placeholder already past its NotAfter is not
// built and is reported as a non-transient error.
//
// ctx bounds the retry attempts, not the promoted validators' lifetimes.
func (s *TrustSet) RetryUnavailable(ctx context.Context) []TrustError {
	if len(s.placeholders) == 0 {
		return nil
	}

	errs := make([]error, len(s.placeholders))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParallelBuilds)
	for i, e := range s.placeholders {
		if e.v.Load() != nil {
			continue
		}
		if err := acquireSem(ctx, sem); err != nil {
			errs[i] = fmt.Errorf("%w: %w", ErrTrustUnavailable, err)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			errs[i] = s.retryPlaceholder(ctx, e)
		}()
	}
	wg.Wait()

	var report []TrustError
	for i, err := range errs {
		if err != nil {
			report = append(report, TrustError{ID: s.placeholders[i].ref.ID, Err: err})
		}
	}
	return report
}

// acquireSem acquires one slot from sem or returns ctx.Err() if ctx is already
// done or cancels while waiting.
func acquireSem(ctx context.Context, sem chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *trustEntry) tryAcquireRetry() bool {
	select {
	case e.retrySem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (e *trustEntry) releaseRetry() {
	<-e.retrySem
}

// retryPlaceholder serializes a single explicit rebuild of placeholder e while
// respecting ctx cancellation both while waiting for an in-flight rebuild and
// during construction.
func (s *TrustSet) retryPlaceholder(ctx context.Context, e *trustEntry) error {
	if e.v.Load() != nil {
		return nil
	}
	if err := s.placeholderRetryPreflight(ctx, e); err != nil {
		return err
	}
	if err := acquireSem(ctx, e.retrySem); err != nil {
		return fmt.Errorf("%w: %w", ErrTrustUnavailable, err)
	}
	defer e.releaseRetry()

	if e.v.Load() != nil {
		return nil
	}
	if err := s.placeholderRetryPreflight(ctx, e); err != nil {
		return err
	}

	v, err := newValidator(s.lifetime, ctx, e.cfg, false)
	if err != nil {
		if s.retryCooldown > 0 && ctx.Err() == nil {
			e.lastAttempt = s.clock()
		}
		if isTransientBuild(err) {
			return fmt.Errorf("%w: %w", ErrTrustUnavailable, err)
		}
		return err
	}
	if !s.installPlaceholder(e, v) {
		return fmt.Errorf("%w: trust set is closed", ErrTrustUnavailable)
	}
	return nil
}

func (s *TrustSet) placeholderRetryPreflight(ctx context.Context, e *trustEntry) error {
	if s.closed.Load() {
		return fmt.Errorf("%w: trust set is closed", ErrTrustUnavailable)
	}
	if !e.notAfter.IsZero() && !s.clock().Before(e.notAfter) {
		return fmt.Errorf("authn: trust is past its NotAfter %s", e.notAfter.UTC().Format(time.RFC3339))
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrTrustUnavailable, err)
	}
	return nil
}

// tryRebuildOnVerify attempts one non-blocking cooldown-gated rebuild of
// placeholder e on behalf of Verify. Concurrent callers fail fast while a
// rebuild is already running; the rebuild itself runs on s.lifetime so a
// client disconnect cannot abort it or poison the cooldown.
func (s *TrustSet) tryRebuildOnVerify(ctx context.Context, e *trustEntry, now time.Time) *Validator {
	if !e.tryAcquireRetry() {
		return e.v.Load()
	}
	if v := e.v.Load(); v != nil {
		e.releaseRetry()
		return v
	}
	if s.closed.Load() || (!e.lastAttempt.IsZero() && now.Sub(e.lastAttempt) < s.retryCooldown) {
		e.releaseRetry()
		return nil
	}

	cfg := e.cfg
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer e.releaseRetry()

		buildCtx, cancel := context.WithTimeout(s.lifetime, constructionTimeout)
		defer cancel()

		v, err := newValidator(s.lifetime, buildCtx, cfg, false)
		if err != nil {
			e.lastAttempt = s.clock()
			return
		}
		s.installPlaceholder(e, v)
	}()

	select {
	case <-done:
		return e.v.Load()
	case <-ctx.Done():
		return nil
	}
}

// installPlaceholder promotes v into placeholder e while e.retrySem is held.
// Returns false (and closes v) if the TrustSet was closed concurrently.
func (s *TrustSet) installPlaceholder(e *trustEntry, v *Validator) bool {
	if s.closed.Load() {
		v.Close()
		return false
	}
	v.policy.trustID = e.ref.ID
	v.trustRef = e.ref
	e.v.Store(v)
	e.cfg = Config{}
	if s.closed.Load() {
		v.Close()
		return false
	}
	return true
}

// unverifiedIssuer reads the `iss` claim and `alg` header from the unverified
// token. The header and payload pass the same strict checks Validate applies
// (unverifiedAlg and unverifiedPayload), so a repeated `iss`, or any other
// repeated name, is refused before routing and no trust is chosen. Neither
// value is trusted: `iss` only picks the trust whose validator then verifies
// the token (including that the verified `iss` equals the trust's issuer), and
// `alg` lets placeholder trusts reject disallowed algorithms before initiating
// recovery. A missing or non-string `iss` returns "", which no trust routes.
func unverifiedIssuer(token string) (string, string, error) {
	malformed := func(err error) error {
		return &Error{Code: CodeInvalidToken, Reason: ReasonMalformed, err: err}
	}
	hdrB64, payB64, err := jwtpeek.SplitCompact(token, maxTokenLength)
	if err != nil {
		return "", "", malformed(err)
	}
	alg, hdrErr := unverifiedAlg(hdrB64)
	if hdrErr != nil {
		return "", "", hdrErr
	}
	raw, payErr := unverifiedPayload(payB64)
	if payErr != nil {
		return "", "", payErr
	}
	// A map keeps the match on "iss" exact: decoding into a struct would also
	// match "ISS" and let it override "iss". Preserve null as a missing issuer
	// for bearer routing, rather than rejecting it as a malformed segment.
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", "", malformed(errors.New("token payload is not a JSON object"))
	}
	var iss string
	if json.Unmarshal(claims["iss"], &iss) != nil {
		return "", alg, nil
	}
	return iss, alg, nil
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

func quoteUntrusted(s string) string { return jwtpeek.QuoteUntrusted(s) }
