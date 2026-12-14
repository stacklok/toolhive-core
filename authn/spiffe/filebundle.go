// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ReloadEventKind identifies a change in a FileBundle poller's state.
type ReloadEventKind string

const (
	// ReloadFailed indicates that reading or parsing the bundle failed.
	ReloadFailed ReloadEventKind = "failed"
	// ReloadSequenceRejected indicates that the bundle violated sequence policy.
	ReloadSequenceRejected ReloadEventKind = "sequence_rejected"
	// ReloadRecovered indicates that a reload succeeded after a failure.
	ReloadRecovered ReloadEventKind = "recovered"
	// ReloadStale indicates that the cached snapshot exceeded a freshness bound.
	ReloadStale ReloadEventKind = "stale"
	// ReloadFresh indicates that the cached snapshot is no longer stale.
	ReloadFresh ReloadEventKind = "fresh"
)

// ReloadEvent reports a state transition in the background poller.
type ReloadEvent struct {
	Kind ReloadEventKind
	Path string
	Err  error // Nil for ReloadRecovered and ReloadFresh; never contains bundle bytes.
}

// FileOption configures a FileBundle.
type FileOption func(*fileConfig)

type fileConfig struct {
	pollInterval  time.Duration
	pollSet       bool
	noPolling     bool
	maxFailureAge time.Duration
	failureAgeSet bool
	maxFileAge    time.Duration
	maxBytes      int64
	clock         func() time.Time
	observer      func(ReloadEvent)
}

// WithPollInterval sets the positive polling interval (default 30 seconds).
// It cannot be combined with WithNoPolling. When polling and a non-zero
// WithMaxFailureAge are both in effect, the failure age must be at least twice
// the interval. Callers should leave more headroom than that, so that one
// missed poll plus read latency does not make the snapshot stale.
func WithPollInterval(d time.Duration) FileOption {
	return func(c *fileConfig) { c.pollInterval, c.pollSet = d, true }
}

// WithNoPolling disables background reloads. The reload observer never fires
// without polling. Because the last successful read never advances without
// polling, the default failure age becomes zero (no bound) unless
// WithMaxFailureAge is set explicitly; WithMaxFileAge still applies.
func WithNoPolling() FileOption {
	return func(c *fileConfig) { c.noPolling = true }
}

// WithMaxFailureAge sets how long a snapshot can be used without a successful
// read (default 24 hours, or zero with WithNoPolling). Zero disables the bound.
// With polling enabled, a non-zero value must be at least twice the poll
// interval; leave more headroom than that so one missed poll plus read latency
// does not make the snapshot stale. With WithNoPolling the value is measured from the initial load and
// the interval check does not apply.
func WithMaxFailureAge(d time.Duration) FileOption {
	return func(c *fileConfig) { c.maxFailureAge, c.failureAgeSet = d, true }
}

// WithMaxFileAge sets the maximum age of the file's modification time. Zero
// (the default) disables this check. When enabled, modification times more
// than one minute in the future are also rejected as stale.
//
// The file's age decides whether the snapshot is served, not whether a reload
// is accepted. A newer-sequence file with an old modification time is accepted,
// so its revocations apply, and Bundle then returns ErrBundleStale until the
// file is rewritten or touched. Restoring an older-sequence file does not help
// because of rollback protection.
func WithMaxFileAge(d time.Duration) FileOption {
	return func(c *fileConfig) { c.maxFileAge = d }
}

// WithMaxBundleBytes sets the positive file size limit (default 1 MiB).
func WithMaxBundleBytes(n int64) FileOption {
	return func(c *fileConfig) { c.maxBytes = n }
}

// WithFileClock sets the clock used for freshness checks (default time.Now).
// The clock must be non-nil and safe for concurrent use.
func WithFileClock(clock func() time.Time) FileOption {
	return func(c *fileConfig) { c.clock = clock }
}

// WithReloadObserver sets a callback for poller state transitions. The callback
// runs synchronously on the poller, must not call Close, and should return
// promptly so it does not delay polling or shutdown. A panic in the callback is
// recovered and discarded. Nil disables observation.
func WithReloadObserver(fn func(ReloadEvent)) FileOption {
	return func(c *fileConfig) { c.observer = fn }
}

var (
	_ BundleSource = (*FileBundle)(nil)
	_ io.Closer    = (*FileBundle)(nil)
)

// FileBundle serves the last accepted SPIFFE bundle from a local file. Once a
// sequenced bundle has been loaded, reloads (including empty revoking bundles)
// must carry a non-decreasing spiffe_sequence and advance it whenever the
// authorities change (SPIFFE Trust Domain and Bundle §4.1.1). It is safe for
// concurrent use and must not be copied.
type FileBundle struct {
	path      string
	cfg       fileConfig
	snap      atomic.Pointer[fileSnapshot]
	closed    atomic.Bool
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

type fileSnapshot struct {
	parsedBundle
	lastReadSuccess time.Time
	fileModTime     time.Time
}

type fileReloadState struct {
	failure ReloadEventKind // Empty means healthy.
	stale   bool
}

// NewFileBundle synchronously loads and validates the bundle at path. It starts
// a background poller unless WithNoPolling is set. Call Close to stop polling.
func NewFileBundle(path string, opts ...FileOption) (*FileBundle, error) {
	if path == "" {
		return nil, errors.New("spiffe: bundle path is empty")
	}
	cfg, err := newFileConfig(opts)
	if err != nil {
		return nil, err
	}
	snapshot, err := readFileSnapshot(path, cfg.maxBytes)
	if err != nil {
		return nil, err
	}
	snapshot.lastReadSuccess = cfg.clock()
	f := &FileBundle{path: path, cfg: cfg}
	f.snap.Store(snapshot)
	if !cfg.noPolling {
		ctx, cancel := context.WithCancel(context.Background())
		f.cancel = cancel
		f.wg.Go(func() { f.poll(ctx) })
	}
	return f, nil
}

func newFileConfig(opts []FileOption) (fileConfig, error) {
	cfg := fileConfig{
		pollInterval:  30 * time.Second,
		maxFailureAge: 24 * time.Hour,
		maxBytes:      1 << 20,
		clock:         time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			return fileConfig{}, errors.New("spiffe: nil bundle file option")
		}
		opt(&cfg)
	}
	if cfg.noPolling && !cfg.failureAgeSet {
		cfg.maxFailureAge = 0
	}
	switch {
	case cfg.pollInterval <= 0:
		return fileConfig{}, errors.New("spiffe: bundle poll interval must be positive")
	case cfg.pollSet && cfg.noPolling:
		return fileConfig{}, errors.New("spiffe: bundle poll interval and no polling are mutually exclusive")
	case cfg.maxFailureAge < 0 || cfg.maxFileAge < 0:
		return fileConfig{}, errors.New("spiffe: bundle age bounds cannot be negative")
	case !cfg.noPolling && cfg.maxFailureAge > 0 && cfg.pollInterval > cfg.maxFailureAge/2:
		return fileConfig{}, errors.New("spiffe: bundle max failure age must be at least twice the poll interval")
	case cfg.maxBytes <= 0:
		return fileConfig{}, errors.New("spiffe: bundle byte limit must be positive")
	case cfg.clock == nil:
		return fileConfig{}, errors.New("spiffe: bundle clock cannot be nil")
	}
	return cfg, nil
}

// Bundle returns the accepted snapshot or ErrBundleStale if it has exceeded a
// freshness bound. The caller owns the slices; certificate and key data are shared
// and must be treated as read-only. Bundle does not read the file or call the observer.
func (f *FileBundle) Bundle(ctx context.Context) (Bundle, error) {
	if err := ctx.Err(); err != nil {
		return Bundle{}, err
	}
	if f.closed.Load() {
		return Bundle{}, errors.New("spiffe: file bundle is closed")
	}
	snapshot := f.snap.Load()
	if f.isStale(snapshot, f.cfg.clock()) {
		return Bundle{}, ErrBundleStale
	}
	return Bundle{
		X509Authorities: slices.Clone(snapshot.bundle.X509Authorities),
		JWTAuthorities:  slices.Clone(snapshot.bundle.JWTAuthorities),
	}, nil
}

// Close stops polling and waits for the poller to exit. It is idempotent.
func (f *FileBundle) Close() error {
	f.closeOnce.Do(func() {
		f.closed.Store(true)
		if f.cancel != nil {
			f.cancel()
			f.wg.Wait()
		}
	})
	return nil
}

func (f *FileBundle) isStale(snapshot *fileSnapshot, now time.Time) bool {
	if age := f.cfg.maxFailureAge; age > 0 && snapshot.lastReadSuccess.Before(now.Add(-age)) {
		return true
	}
	age := f.cfg.maxFileAge
	return age > 0 && (snapshot.fileModTime.Before(now.Add(-age)) || snapshot.fileModTime.After(now.Add(time.Minute)))
}

func (f *FileBundle) poll(ctx context.Context) {
	ticker := time.NewTicker(f.cfg.pollInterval)
	defer ticker.Stop()
	var state fileReloadState
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			f.pollOnce(&state)
		}
	}
}

func (f *FileBundle) pollOnce(state *fileReloadState) {
	candidate, err := readFileSnapshot(f.path, f.cfg.maxBytes)
	now := f.cfg.clock()
	current := f.snap.Load()
	// Sample the outgoing snapshot before a successful reload can mask staleness.
	wasStale := f.isStale(current, now)
	var failure ReloadEventKind
	if err != nil {
		failure = ReloadFailed
	} else if err = checkBundleSequence(current.parsedBundle, candidate.parsedBundle); err != nil {
		failure = ReloadSequenceRejected
	} else {
		// A valid empty bundle with an advancing sequence revokes all keys. A valid
		// equal-sequence bundle has the same authorities but still refreshes both
		// freshness timestamps.
		candidate.lastReadSuccess = now
		f.snap.Store(candidate)
	}

	if failure != state.failure {
		state.failure = failure
		if failure == "" {
			f.observe(ReloadRecovered, nil)
		} else {
			f.observe(failure, err)
		}
	}
	f.observeStaleness(state, wasStale)
	if failure == "" {
		f.observeStaleness(state, f.isStale(candidate, now))
	}
}

func (f *FileBundle) observeStaleness(state *fileReloadState, stale bool) {
	if stale != state.stale {
		state.stale = stale
		if stale {
			f.observe(ReloadStale, ErrBundleStale)
		} else {
			f.observe(ReloadFresh, nil)
		}
	}
}

func (f *FileBundle) observe(kind ReloadEventKind, err error) {
	if f.cfg.observer != nil {
		defer func() { _ = recover() }()
		f.cfg.observer(ReloadEvent{Kind: kind, Path: f.path, Err: err})
	}
}

func checkBundleSequence(current, candidate parsedBundle) error {
	if current.sequence == nil {
		return nil
	}
	// Unlike SPIFFE federation's latest-wins rule for omitted sequences, reject
	// omission and rollback to prevent replay — including for empty revoking
	// bundles, which must advance spiffe_sequence per SPIFFE Trust Domain and
	// Bundle §4.1.1. A ratchet or SPIRE reset (which can emit sequence zero by
	// omitting it) can require a restart or reconfiguration.
	switch {
	case candidate.sequence == nil:
		return errors.New("spiffe: bundle sequence omitted after a sequenced bundle")
	case *candidate.sequence < *current.sequence:
		return errors.New("spiffe: bundle sequence rolled back")
	case *candidate.sequence == *current.sequence && !candidate.equal(current):
		return errors.New("spiffe: bundle authorities changed without advancing the sequence")
	default:
		return nil
	}
}

func readFileSnapshot(path string, maxBytes int64) (*fileSnapshot, error) {
	file, err := openRegularNonBlock(path)
	if err != nil {
		return nil, fmt.Errorf("spiffe: cannot open bundle file: %w", err)
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("spiffe: cannot stat bundle file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("spiffe: bundle file is not regular")
	}
	if info.Size() > maxBytes {
		return nil, errBundleFileTooLarge
	}
	data, err := readBundleBytes(file, maxBytes)
	if err != nil {
		return nil, err
	}
	parsed, err := parseBundleJSON(data)
	if err != nil {
		return nil, err
	}
	return &fileSnapshot{parsedBundle: parsed, fileModTime: info.ModTime()}, nil
}

var errBundleFileTooLarge = errors.New("spiffe: bundle file exceeds byte limit")

func readBundleBytes(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes))
	if err == nil && int64(len(data)) == maxBytes {
		// Probe separately for growth past the limit; maxBytes+1 can overflow.
		var extra [1]byte
		var n int
		n, err = io.ReadFull(r, extra[:])
		if n != 0 {
			return nil, errBundleFileTooLarge
		}
		if err == io.EOF {
			err = nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("spiffe: cannot read bundle file: %w", err)
	}
	return data, nil
}
