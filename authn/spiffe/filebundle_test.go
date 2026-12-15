// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	fileBundleTestName    = "bundle.json"
	fileBundleTestEmpty   = `{"keys":[]}`
	fileBundleTestInvalid = `{"keys":["sensitive-canary"`
	fileBundleTestTimeout = 5 * time.Second
)

func TestFileBundleStartup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := filepath.Join(dir, fileBundleTestName)
	invalid := filepath.Join(dir, "invalid.json")
	require.NoError(t, os.WriteFile(valid, []byte(fileBundleTestEmpty), 0o600))
	require.NoError(t, os.WriteFile(invalid, []byte(fileBundleTestInvalid), 0o600))

	tests := []struct {
		name, path, wantErr string
		wantIs              error
		opts                []FileOption
	}{
		{name: "empty path", wantErr: "path is empty"},
		{name: "missing", path: filepath.Join(dir, "missing"), wantErr: "cannot open", wantIs: os.ErrNotExist},
		{name: "directory", path: dir, wantErr: "not regular"},
		{name: "invalid JSON", path: invalid, wantErr: "invalid bundle JSON"},
		{name: "over byte limit", path: valid, opts: []FileOption{WithMaxBundleBytes(int64(len(fileBundleTestEmpty) - 1))},
			wantErr: "exceeds byte limit"},
		{name: "at byte limit", path: valid, opts: []FileOption{WithNoPolling(), WithMaxBundleBytes(int64(len(fileBundleTestEmpty)))}},
		{name: "nil option", path: valid, opts: []FileOption{nil}, wantErr: "nil bundle file option"},
		{name: "nil file clock", path: valid, opts: []FileOption{WithFileClock(nil)}, wantErr: "clock cannot be nil"},
		{name: "negative failure age", path: valid, opts: []FileOption{WithMaxFailureAge(-time.Second)}, wantErr: "cannot be negative"},
		{name: "negative file age", path: valid, opts: []FileOption{WithMaxFileAge(-time.Second)}, wantErr: "cannot be negative"},
		{name: "zero poll interval", path: valid, opts: []FileOption{WithPollInterval(0)}, wantErr: "interval must be positive"},
		{name: "negative poll interval", path: valid, opts: []FileOption{WithPollInterval(-time.Second)}, wantErr: "interval must be positive"},
		{name: "zero byte limit", path: valid, opts: []FileOption{WithMaxBundleBytes(0)}, wantErr: "byte limit must be positive"},
		{name: "negative byte limit", path: valid, opts: []FileOption{WithMaxBundleBytes(-1)}, wantErr: "byte limit must be positive"},
		{name: "poll then no polling", path: valid, opts: []FileOption{WithPollInterval(time.Second), WithNoPolling()},
			wantErr: "mutually exclusive"},
		{name: "no polling then poll", path: valid, opts: []FileOption{WithNoPolling(), WithPollInterval(time.Second)},
			wantErr: "mutually exclusive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := NewFileBundle(tt.path, tt.opts...)
			if f != nil {
				t.Cleanup(func() { require.NoError(t, f.Close()) })
			}
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				if tt.wantIs != nil {
					require.ErrorIs(t, err, tt.wantIs)
				}
				require.Nil(t, f)
				return
			}
			require.NoError(t, err)
			got, err := f.Bundle(t.Context())
			require.NoError(t, err)
			require.Equal(t, Bundle{}, got)
		})
	}
}

func TestFileBundleReadLimit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, data string
		wantErr    error
	}{
		{name: "under limit", data: "ab"},
		{name: "at limit", data: "abc"},
		{name: "grew past stat limit", data: "abcd", wantErr: errBundleFileTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readBundleBytes(strings.NewReader(tt.data), 3)
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				require.Equal(t, tt.data, string(got))
			} else {
				require.Nil(t, got)
			}
		})
	}
}

func TestFileBundleConfigMapSwap(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, fileBundleTestName)
	dataLink := filepath.Join(dir, "..data")
	initial := time.Unix(1_700_000_000, 0)
	now := initial.Add(time.Second)
	for i, version := range []string{"..version1", "..version2"} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, version), 0o700))
		stamp := initial.Add(time.Duration(i) * time.Second)
		writeFileBundleTest(t, filepath.Join(dir, version, fileBundleTestName),
			fileBundleTestData(t, int64(i+1), strconv.Itoa(i+1)), stamp)
	}
	require.NoError(t, os.Symlink("..version1", dataLink))
	require.NoError(t, os.Symlink(filepath.Join("..data", fileBundleTestName), path))
	f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }))
	requireFileBundleAuthorities(t, f, "1")
	requireFileBundleTimes(t, f, now, initial)

	nextLink := filepath.Join(dir, "..data_tmp")
	require.NoError(t, os.Symlink("..version2", nextLink))
	require.NoError(t, os.Rename(nextLink, dataLink))
	requireFileBundleAuthorities(t, f, "1") // Bundle only reads the cached snapshot.
	now = now.Add(time.Second)
	f.pollOnce(&fileReloadState{})
	requireFileBundleAuthorities(t, f, "2")
	requireFileBundleTimes(t, f, now, initial.Add(time.Second))
}

func TestFileBundleSequenceTransitions(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), fileBundleTestName)
	now := time.Unix(1_700_000_000, 0)
	wantRead, wantMod := now, now.Add(-time.Second)
	writeFileBundleTest(t, path, fileBundleTestData(t, 1, ""), wantMod)
	f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }))
	requireFileBundleAuthorities(t, f, "1")
	requireFileBundleTimes(t, f, wantRead, wantMod)

	// Both revocation cases start from a populated snapshot; the old authorities
	// must not come back on replay after the revoking sequence is accepted.
	authorities := fileBundleTestAuthorities(t, 4)
	seqOne := fileBundleTestDocument(t, authorities, "1", 15)
	seqOneNewHint := fileBundleTestDocument(t, authorities, "1", 60)
	nearMax := fileBundleTestData(t, 5, "18446744073709551614")
	steps := []struct {
		name, data, wantID string
		rejected           bool
	}{
		{name: "unsequenced replaces unsequenced", data: fileBundleTestData(t, 2, ""), wantID: "2"},
		{name: "upgrade to sequence zero", data: fileBundleTestData(t, 3, "0"), wantID: "3"},
		{name: "omission after zero", data: fileBundleTestData(t, 4, ""), wantID: "3", rejected: true},
		{name: "advance", data: seqOne, wantID: "4"},
		{name: "rollback", data: fileBundleTestData(t, 3, "0"), wantID: "4", rejected: true},
		{name: "equal sequence with changed authorities", data: fileBundleTestData(t, 5, "1"), wantID: "4", rejected: true},
		{name: "equal sequence with unchanged authorities", data: seqOne, wantID: "4"},
		{name: "equal sequence with only refresh hint changed", data: seqOneNewHint, wantID: "4"},
		{name: "empty array revokes", data: `{"spiffe_sequence":2,"keys":[]}`},
		{name: "replay after empty array", data: seqOne, rejected: true},
		{name: "restore with a higher sequence", data: nearMax, wantID: "5"},
		{name: "all ignored revokes", data: `{"spiffe_sequence":18446744073709551615,"keys":[` +
			`{"use":"wit-svid","d":"ignored"},{"use":"jwt-svid","kty":"AKP"}]}`},
		{name: "replay after all ignored", data: nearMax, rejected: true},
	}
	var state fileReloadState
	for _, step := range steps {
		t.Log(step.name)
		now = now.Add(2 * time.Second)
		modTime := now.Add(-time.Second)
		writeFileBundleTest(t, path, step.data, modTime)
		f.pollOnce(&state)
		if step.rejected {
			require.Equal(t, ReloadSequenceRejected, state.failure, step.name)
		} else {
			require.Empty(t, state.failure, step.name)
			wantRead, wantMod = now, modTime
		}
		requireFileBundleAuthorities(t, f, step.wantID)
		requireFileBundleTimes(t, f, wantRead, wantMod)
	}
}

func TestFileBundleEmptyFollowsSequencePolicy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), fileBundleTestName)
	now := time.Unix(1_700_000_000, 0)
	seqTen := fileBundleTestData(t, 1, "10")
	writeFileBundleTest(t, path, seqTen, now)
	f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }))
	requireFileBundleAuthorities(t, f, "1")

	steps := []struct {
		name, data, wantID string
		rejected           bool
	}{
		{name: "unsequenced empty rejected", data: fileBundleTestEmpty, wantID: "1", rejected: true},
		{name: "lower sequence empty rejected", data: `{"spiffe_sequence":3,"keys":[]}`, wantID: "1", rejected: true},
		{name: "equal sequence empty rejected when populated", data: `{"spiffe_sequence":10,"keys":[]}`, wantID: "1", rejected: true},
		{name: "ignored-only bundle without sequence rejected", data: `{"keys":[{"use":"sig"}]}`, wantID: "1", rejected: true},
		{name: "higher sequence empty revokes", data: `{"spiffe_sequence":11,"keys":[]}`},
		{name: "equal sequence empty accepted when already empty", data: `{"spiffe_sequence":11,"keys":[]}`},
		{name: "replay of populated sequence 10 rejected", data: seqTen, rejected: true},
		{name: "sequence 12 restores trust", data: fileBundleTestData(t, 2, "12"), wantID: "2"},
		{name: "unsequenced populated rejected", data: fileBundleTestData(t, 3, ""), wantID: "2", rejected: true},
		{name: "higher sequence ignored-only bundle revokes", data: `{"spiffe_sequence":13,"keys":[{"use":"sig"}]}`},
	}
	var state fileReloadState
	for _, step := range steps {
		now = now.Add(time.Second)
		writeFileBundleTest(t, path, step.data, now)
		f.pollOnce(&state)
		if step.rejected {
			require.Equal(t, ReloadSequenceRejected, state.failure, step.name)
		} else {
			require.Empty(t, state.failure, step.name)
		}
		requireFileBundleAuthorities(t, f, step.wantID)
	}
	require.NotNil(t, f.snap.Load().sequence)
	require.EqualValues(t, 13, *f.snap.Load().sequence)
}

func TestFileBundleEmptyFloorAndUnsequenced(t *testing.T) {
	t.Parallel()
	type step struct {
		name, data, wantID string
		rejected           bool
		wantSeq            *uint64
	}
	seq := func(n uint64) *uint64 { return &n }
	tests := []struct {
		name    string
		initial string
		steps   []step
	}{
		{name: "higher empty raises the floor", initial: fileBundleTestData(t, 1, "10"), steps: []step{
			{name: "empty 20", data: `{"spiffe_sequence":20,"keys":[]}`, wantSeq: seq(20)},
			{name: "populated 15", data: fileBundleTestData(t, 2, "15"), rejected: true, wantSeq: seq(20)},
			{name: "populated 20", data: fileBundleTestData(t, 3, "20"), rejected: true, wantSeq: seq(20)},
			{name: "populated 21", data: fileBundleTestData(t, 4, "21"), wantID: "4", wantSeq: seq(21)},
		}},
		{name: "unsequenced current then empty", initial: fileBundleTestData(t, 1, ""), steps: []step{
			{name: "unsequenced empty bundle", data: fileBundleTestEmpty},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), fileBundleTestName)
			now := time.Unix(1_700_000_000, 0)
			writeFileBundleTest(t, path, tt.initial, now)
			f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }))
			var state fileReloadState
			for _, st := range tt.steps {
				now = now.Add(time.Second)
				writeFileBundleTest(t, path, st.data, now)
				f.pollOnce(&state)
				if st.rejected {
					require.Equal(t, ReloadSequenceRejected, state.failure, st.name)
				} else {
					require.Empty(t, state.failure, st.name)
				}
				requireFileBundleAuthorities(t, f, st.wantID)
				got := f.snap.Load().sequence
				if st.wantSeq == nil {
					require.Nil(t, got, st.name)
				} else {
					require.NotNil(t, got, st.name)
					require.Equal(t, *st.wantSeq, *got, st.name)
				}
			}
		})
	}
}

func TestFileBundleStaleCandidateSemantics(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), fileBundleTestName)
	seqTen := fileBundleTestData(t, 1, "10")
	seqEleven := fileBundleTestData(t, 2, "11")
	writeFileBundleTest(t, path, seqTen, now)
	f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }),
		WithMaxFileAge(10*time.Minute))
	requireFileBundleAuthorities(t, f, "1")

	var state fileReloadState
	now = now.Add(time.Second)
	writeFileBundleTest(t, path, seqEleven, now.Add(-2*time.Hour))
	f.pollOnce(&state)
	require.Empty(t, state.failure)
	_, err := f.Bundle(t.Context())
	require.ErrorIs(t, err, ErrBundleStale)

	writeFileBundleTest(t, path, seqTen, now)
	f.pollOnce(&state)
	require.Equal(t, ReloadSequenceRejected, state.failure)
	_, err = f.Bundle(t.Context())
	require.ErrorIs(t, err, ErrBundleStale)

	writeFileBundleTest(t, path, seqEleven, now)
	f.pollOnce(&state)
	require.Empty(t, state.failure)
	requireFileBundleAuthorities(t, f, "2")
}

func TestFileBundleFreshnessConfig(t *testing.T) {
	t.Parallel()
	const interval = time.Minute
	path := filepath.Join(t.TempDir(), fileBundleTestName)
	require.NoError(t, os.WriteFile(path, []byte(fileBundleTestEmpty), 0o600))
	tests := []struct {
		name      string
		opts      []FileOption
		wantErr   string
		advance   time.Duration
		wantStale bool
	}{
		{name: "polling below twice interval", opts: []FileOption{WithPollInterval(interval), WithMaxFailureAge(2*interval - 1)},
			wantErr: "at least twice the poll interval"},
		{name: "polling at twice interval", opts: []FileOption{WithPollInterval(interval), WithMaxFailureAge(2 * interval)}},
		{name: "polling with zero failure age", opts: []FileOption{WithPollInterval(interval), WithMaxFailureAge(0)}},
		{name: "default polling with short failure age", opts: []FileOption{WithMaxFailureAge(time.Second)},
			wantErr: "at least twice the poll interval"},
		{name: "no polling default is unbounded", opts: []FileOption{WithNoPolling()}, advance: 25 * time.Hour},
		{name: "no polling explicit bound", opts: []FileOption{WithNoPolling(), WithMaxFailureAge(time.Hour)},
			advance: time.Hour + time.Second, wantStale: true},
		{name: "no polling explicit bound not yet reached", opts: []FileOption{WithNoPolling(), WithMaxFailureAge(time.Hour)},
			advance: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(1_700_000_000, 0)
			opts := append([]FileOption{WithFileClock(func() time.Time { return now })}, tt.opts...)
			f, err := NewFileBundle(path, opts...)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.Close()) })
			now = now.Add(tt.advance)
			_, err = f.Bundle(t.Context())
			if tt.wantStale {
				require.ErrorIs(t, err, ErrBundleStale)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestFileBundleFileAge(t *testing.T) {
	t.Parallel()
	const maxAge = 10 * time.Minute
	for _, tt := range []struct {
		name    string
		offset  time.Duration
		maxAge  time.Duration
		wantErr error
	}{
		{name: "exactly at age limit", offset: -maxAge, maxAge: maxAge},
		{name: "older than age limit", offset: -maxAge - time.Second, maxAge: maxAge, wantErr: ErrBundleStale},
		{name: "exactly at future tolerance", offset: time.Minute, maxAge: maxAge},
		{name: "beyond future tolerance", offset: time.Minute + time.Second, maxAge: maxAge, wantErr: ErrBundleStale},
		{name: "disabled ignores old mtime", offset: -48 * time.Hour},
		{name: "disabled ignores future mtime", offset: 48 * time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(1_700_000_000, 0)
			path := filepath.Join(t.TempDir(), fileBundleTestName)
			writeFileBundleTest(t, path, fileBundleTestEmpty, now.Add(tt.offset))
			f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }), WithMaxFileAge(tt.maxAge))
			_, err := f.Bundle(t.Context())
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestFileBundleFailureAge(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		maxAge  time.Duration
		wantErr error
	}{
		{name: "enabled", maxAge: time.Minute, wantErr: ErrBundleStale},
		{name: "disabled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			start := time.Unix(1_700_000_000, 0)
			now := start
			path := filepath.Join(t.TempDir(), fileBundleTestName)
			data := fileBundleTestData(t, 1, "1")
			writeFileBundleTest(t, path, data, start)
			f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }), WithMaxFailureAge(tt.maxAge))
			var state fileReloadState
			require.NoError(t, os.Remove(path))
			now = start.Add(time.Minute)
			f.pollOnce(&state)
			requireFileBundleAuthorities(t, f, "1")
			now = now.Add(time.Second)
			f.pollOnce(&state)
			got, err := f.Bundle(t.Context())
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				require.Equal(t, Bundle{}, got)
			} else {
				requireFileBundleAuthorities(t, f, "1")
			}
			requireFileBundleTimes(t, f, start, start)

			writeFileBundleTest(t, path, data, now)
			f.pollOnce(&state)
			requireFileBundleAuthorities(t, f, "1")
			requireFileBundleTimes(t, f, now, now)
		})
	}
}

func TestFileBundleObserverEdges(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), fileBundleTestName)
	good := fileBundleTestData(t, 1, "2")
	rollback := fileBundleTestData(t, 2, "1")
	writeFileBundleTest(t, path, good, now)
	var events []ReloadEvent
	f := openFileBundleTest(t, path, WithNoPolling(), WithFileClock(func() time.Time { return now }),
		WithMaxFailureAge(time.Minute), WithReloadObserver(func(event ReloadEvent) {
			events = append(events, event)
			if event.Kind == ReloadFailed {
				panic("observer failure")
			}
		}))
	require.Empty(t, events)

	var state fileReloadState
	for _, step := range []struct {
		name, data string
		advance    time.Duration
		stale      bool
		want       []ReloadEventKind
	}{
		{name: "healthy", data: good},
		{name: "parse error with panicking observer", data: fileBundleTestInvalid, want: []ReloadEventKind{ReloadFailed}},
		{name: "same failure suppressed", data: fileBundleTestInvalid},
		{name: "failure kind changes", data: rollback, want: []ReloadEventKind{ReloadSequenceRejected}},
		{name: "stale despite same failure", data: rollback, advance: time.Minute + time.Second, stale: true,
			want: []ReloadEventKind{ReloadStale}},
		{name: "steady stale", data: rollback, stale: true},
		{name: "failure kind changes while stale", data: fileBundleTestInvalid, stale: true, want: []ReloadEventKind{ReloadFailed}},
		{name: "recovery", data: good, want: []ReloadEventKind{ReloadRecovered, ReloadFresh}},
		{name: "steady fresh", data: good},
		{name: "failure before stale on the same poll", data: fileBundleTestInvalid, advance: time.Minute + time.Second,
			stale: true, want: []ReloadEventKind{ReloadFailed, ReloadStale}},
	} {
		t.Log(step.name)
		events = nil
		now = now.Add(step.advance)
		if step.stale {
			_, err := f.Bundle(t.Context())
			require.ErrorIs(t, err, ErrBundleStale)
			require.Empty(t, events, "Bundle must not notify the observer")
		}
		writeFileBundleTest(t, path, step.data, now)
		f.pollOnce(&state)
		require.Len(t, events, len(step.want))
		for i, want := range step.want {
			require.Equal(t, want, events[i].Kind)
			require.Equal(t, path, events[i].Path)
			switch want {
			case ReloadFailed, ReloadSequenceRejected:
				require.Error(t, events[i].Err)
				require.NotContains(t, events[i].Err.Error(), "sensitive-canary")
			case ReloadStale:
				require.ErrorIs(t, events[i].Err, ErrBundleStale)
			case ReloadFresh, ReloadRecovered:
				require.NoError(t, events[i].Err)
			}
		}
	}
}

func TestFileBundleObserverStaleOnSuccessfulPoll(t *testing.T) {
	t.Parallel()
	const maxAge = time.Minute
	for _, tt := range []struct {
		name string
		ages []FileOption
	}{
		{name: "last successful read expired", ages: []FileOption{WithMaxFailureAge(maxAge)}},
		{name: "file mtime expired", ages: []FileOption{WithMaxFailureAge(0), WithMaxFileAge(maxAge)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(1_700_000_000, 0)
			path := filepath.Join(t.TempDir(), fileBundleTestName)
			writeFileBundleTest(t, path, fileBundleTestEmpty, now)
			var events []ReloadEvent
			var clockReads int
			clock := func() time.Time {
				clockReads++
				return now
			}
			f := openFileBundleTest(t, path, append(tt.ages, WithNoPolling(), WithFileClock(clock),
				WithReloadObserver(func(event ReloadEvent) { events = append(events, event) }))...)
			var state fileReloadState
			f.pollOnce(&state)
			require.Empty(t, events)

			now = now.Add(maxAge + time.Second)
			_, err := f.Bundle(t.Context())
			require.ErrorIs(t, err, ErrBundleStale)
			require.Empty(t, events, "Bundle must not notify the observer")
			writeFileBundleTest(t, path, fileBundleTestEmpty, now)
			clockReads = 0
			f.pollOnce(&state)
			require.Equal(t, 1, clockReads, "both snapshots must be sampled at the same time")
			require.Equal(t, []ReloadEvent{
				{Kind: ReloadStale, Path: path, Err: ErrBundleStale},
				{Kind: ReloadFresh, Path: path},
			}, events)
			_, err = f.Bundle(t.Context())
			require.NoError(t, err)
			events = nil
			f.pollOnce(&state)
			require.Empty(t, events)
		})
	}
}

func TestFileBundleConcurrentPollingAndClose(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), fileBundleTestName)
	initial := fileBundleTestData(t, 1, "1")
	rotated := fileBundleTestData(t, 2, "2")
	require.NoError(t, os.WriteFile(path, []byte(initial), 0o600))
	observed := make(chan ReloadEvent, 1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	f := openFileBundleTest(t, path, WithPollInterval(5*time.Millisecond), WithReloadObserver(func(event ReloadEvent) {
		if event.Kind == ReloadFailed {
			select {
			case observed <- event:
				<-resume
			case <-resume:
			}
		}
	}))
	t.Cleanup(release) // Unblock the poller before the FileBundle cleanup calls Close.

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := f.Bundle(ctx)
	require.ErrorIs(t, err, context.Canceled)
	requireFileBundleAuthorities(t, f, "1")

	const readers, closers = 4, 3
	ready := make(chan struct{}, readers)
	readResults := make(chan error, readers)
	stopReaders := make(chan struct{})
	defer close(stopReaders)
	for range readers {
		go func() { readResults <- exerciseFileBundleReader(t.Context(), f, ready, stopReaders) }()
	}
	for range readers {
		awaitFileBundleResult(t, ready)
	}

	// Rename whole files so the real poller never sees a truncated write.
	replaceFileBundleTest(t, path, rotated)
	require.Eventually(t, func() bool {
		bundle, err := f.Bundle(t.Context())
		return err == nil && len(bundle.JWTAuthorities) == 1 && bundle.JWTAuthorities[0].KeyID == "2"
	}, fileBundleTestTimeout, 5*time.Millisecond)
	requireFileBundleAuthorities(t, f, "2")

	replaceFileBundleTest(t, path, fileBundleTestInvalid)
	event := awaitFileBundleResult(t, observed)
	require.Equal(t, ReloadFailed, event.Kind)
	require.Error(t, event.Err)
	requireFileBundleAuthorities(t, f, "2")
	closeResults := make(chan error, closers)
	for range closers {
		go func() { closeResults <- f.Close() }()
	}
	// Readers stop only once they see the closed error (or a test failure).
	// This ensures Close has started while the poller is still in its callback.
	for range readers {
		require.NoError(t, awaitFileBundleResult(t, readResults))
	}
	select {
	case err := <-closeResults:
		t.Fatalf("Close returned before the poller exited: %v", err)
	default:
	}
	release()
	for range closers {
		require.NoError(t, awaitFileBundleResult(t, closeResults))
	}
	require.NoError(t, f.Close())
	_, err = f.Bundle(t.Context())
	require.ErrorContains(t, err, "file bundle is closed")
}

func exerciseFileBundleReader(ctx context.Context, f *FileBundle, ready chan<- struct{}, stop <-chan struct{}) error {
	started := false
	for {
		select {
		case <-stop:
			return ctx.Err()
		default:
		}
		got, err := f.Bundle(ctx)
		if err != nil {
			if started && f.closed.Load() && strings.Contains(err.Error(), "file bundle is closed") {
				return nil
			}
			return err
		}
		if len(got.X509Authorities) != 1 || len(got.JWTAuthorities) != 1 || got.X509Authorities[0] == nil ||
			got.JWTAuthorities[0].Key == nil {
			return fmt.Errorf("reader saw missing authorities")
		}
		kid := got.JWTAuthorities[0].KeyID
		if (kid != "1" && kid != "2") || got.X509Authorities[0].SerialNumber.String() != kid {
			return fmt.Errorf("reader saw mismatched authorities: cert serial %s, kid %q", got.X509Authorities[0].SerialNumber, kid)
		}
		got.X509Authorities[0] = nil
		clear(got.JWTAuthorities)
		if !started {
			ready <- struct{}{}
			started = true
		}
	}
}

func awaitFileBundleResult[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(fileBundleTestTimeout):
		t.Fatal("timed out waiting for FileBundle goroutine")
		var zero T
		return zero
	}
}

func openFileBundleTest(t *testing.T, path string, opts ...FileOption) *FileBundle {
	t.Helper()
	f, err := NewFileBundle(path, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	return f
}

func writeFileBundleTest(t *testing.T, path, data string, modTime time.Time) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
	require.NoError(t, os.Chtimes(path, modTime, modTime))
}

func replaceFileBundleTest(t *testing.T, path, data string) {
	t.Helper()
	tmp := path + ".new"
	require.NoError(t, os.WriteFile(tmp, []byte(data), 0o600))
	require.NoError(t, os.Rename(tmp, path))
}

func fileBundleTestData(t *testing.T, serial int64, sequence string) string {
	t.Helper()
	return fileBundleTestDocument(t, fileBundleTestAuthorities(t, serial), sequence, 30)
}

func fileBundleTestAuthorities(t *testing.T, serial int64) []map[string]any {
	t.Helper()
	cert, key := x509TestRoot(t, serial)
	jwt := bundleTestJWK(t, key.Public(), bundleJWTUse)
	jwt["kid"] = strconv.FormatInt(serial, 10)
	x509 := map[string]any{"kty": bundleEC, "use": bundleX509Use, "x5c": []string{base64.StdEncoding.EncodeToString(cert.Raw)}}
	return []map[string]any{jwt, x509}
}

func fileBundleTestDocument(t *testing.T, authorities []map[string]any, sequence string, refreshHint int) string {
	t.Helper()
	doc := map[string]any{"keys": authorities, "spiffe_refresh_hint": refreshHint}
	if sequence != "" {
		doc["spiffe_sequence"] = json.Number(sequence)
	}
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	return string(data)
}

func requireFileBundleAuthorities(t *testing.T, f *FileBundle, wantID string) {
	t.Helper()
	got, err := f.Bundle(t.Context())
	require.NoError(t, err)
	if wantID == "" {
		require.Empty(t, got.JWTAuthorities)
		require.Empty(t, got.X509Authorities)
		return
	}
	require.Len(t, got.JWTAuthorities, 1)
	require.Equal(t, wantID, got.JWTAuthorities[0].KeyID)
	require.NotNil(t, got.JWTAuthorities[0].Key)
	require.Len(t, got.X509Authorities, 1)
	require.NotNil(t, got.X509Authorities[0])
	require.Equal(t, wantID, got.X509Authorities[0].SerialNumber.String())
}

func requireFileBundleTimes(t *testing.T, f *FileBundle, wantRead, wantMod time.Time) {
	t.Helper()
	snap := f.snap.Load()
	require.True(t, snap.lastReadSuccess.Equal(wantRead), "lastReadSuccess = %v, want %v", snap.lastReadSuccess, wantRead)
	require.True(t, snap.fileModTime.Equal(wantMod), "fileModTime = %v, want %v", snap.fileModTime, wantMod)
}
