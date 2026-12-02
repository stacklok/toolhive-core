// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	refusalType   = "widgets.widget.delete"
	refusalReason = "forbidden"
	anonType      = "auth.token.verify"
	testPod       = "example-pod"
)

var tokenTarget = Target{Type: "token"}

// refusalHarness is a limiter writing through the audit handler middleware
// to a buffer, with a builder and a manual metric reader. Build it inside a
// synctest bubble, so the limiter's timer runs on the bubble's fake clock.
type refusalHarness struct {
	t      *testing.T
	b      *EventBuilder
	l      *RefusalLimiter
	out    *lockedBuffer
	reader *sdkmetric.ManualReader
}

func newRefusalHarness(t *testing.T) *refusalHarness {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	out := &lockedBuffer{}
	logger := slog.New(HandlerMiddleware(WithWriter(out))(slog.NewTextHandler(io.Discard, nil)))
	h := &refusalHarness{
		t:      t,
		b:      NewEventBuilder(testComponent, WithBuilderMeterProvider(mp), WithSourceName(testPod)),
		l:      NewRefusalLimiter(logger, testComponent, WithRefusalMeterProvider(mp), WithRefusalSourceName(testPod)),
		out:    out,
		reader: reader,
	}
	t.Cleanup(func() {
		require.NoError(t, h.l.Close())
		_ = mp.Shutdown(context.Background())
	})
	return h
}

// refuse builds a refusal and writes it through the limiter.
func (h *refusalHarness) refuse(ctx context.Context, eventType string, target Target, opts ...EventOption) {
	h.t.Helper()
	events, err := h.b.NewRefusal(ctx, eventType, target, opts...)
	require.NoError(h.t, err)
	h.l.LogEvents(ctx, events)
}

// event builds an event with NewEvent and writes it through the limiter.
func (h *refusalHarness) event(ctx context.Context, eventType, outcome string, opts ...EventOption) {
	h.t.Helper()
	events, err := h.b.NewEvent(ctx, eventType, testTarget, outcome, opts...)
	require.NoError(h.t, err)
	h.l.LogEvents(ctx, events)
}

// lines returns every line written so far, decoded.
func (h *refusalHarness) lines() []map[string]any {
	h.t.Helper()
	var out []map[string]any
	for _, line := range bytes.SplitAfter([]byte(h.out.String()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		out = append(out, decode(h.t, line))
	}
	return out
}

// summaries returns the lines that carry metadata.extra.suppressed.
func (h *refusalHarness) summaries() []map[string]any {
	var out []map[string]any
	for _, line := range h.lines() {
		if _, ok := extraOf(line)[MetadataExtraKeySuppressed]; ok {
			out = append(out, line)
		}
	}
	return out
}

// refusalCounts returns the refusal counter's totals by the recorded
// attribute, and by type.
func (h *refusalHarness) refusalCounts() (byRecorded map[bool]int64, byType map[string]int64) {
	h.t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(h.t, h.reader.Collect(context.Background(), &rm))
	byRecorded, byType = map[bool]int64{}, map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != RefusalsMetricName {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(h.t, ok)
			for _, dp := range sum.DataPoints {
				recorded, _ := dp.Attributes.Value("recorded")
				eventType, _ := dp.Attributes.Value("type")
				_, hasReason := dp.Attributes.Value("reason")
				assert.False(h.t, hasReason, "the refusal counter has no reason attribute")
				byRecorded[recorded.AsBool()] += dp.Value
				byType[eventType.AsString()] += dp.Value
			}
		}
	}
	return byRecorded, byType
}

// closeWindows advances the fake clock past every open window and waits for
// the limiter to write the summaries.
func closeWindows() {
	time.Sleep(RefusalWindow)
	synctest.Wait()
}

func extraOf(line map[string]any) map[string]any {
	metadata, _ := line["metadata"].(map[string]any)
	extra, _ := metadata["extra"].(map[string]any)
	return extra
}

func subjectsOf(line map[string]any) map[string]any {
	s, _ := line["subjects"].(map[string]any)
	return s
}

func refusalUserCtx(userID string) context.Context {
	ctx := ContextWithActor(context.Background(), NewUserActor(userID, testIssuer))
	return ContextWithRequestID(ctx, "req-"+userID)
}

// anonCtx returns a context whose anonymous actor has its own issuer and
// token fingerprint.
func anonCtx(i int) context.Context {
	ctx := ContextWithActor(context.Background(), NewAnonymousActor(
		WithActorIssuer(fmt.Sprintf("https://issuer-%d.example.com", i)),
		WithActorTokenFingerprint(fmt.Sprintf("fp-%d", i)),
	))
	return ContextWithRequestID(ctx, fmt.Sprintf("req-anon-%d", i))
}

func TestNewRefusal(t *testing.T) {
	t.Parallel()
	b, errs := newTestBuilder(t)
	user := refusalUserCtx("u-1")

	tests := []struct {
		name    string
		ctx     context.Context
		opts    []EventOption
		wantErr error
	}{
		{name: "user refusal", ctx: user, opts: []EventOption{WithReason(refusalReason)}},
		{name: "anonymous refusal", ctx: anonCtx(1), opts: []EventOption{WithReason("invalid_token")}},
		{
			name: "source option ignored",
			ctx:  user,
			opts: []EventOption{WithSource(EventSource{Type: SourceTypeNetwork, Value: "203.0.113.7"})},
		},
		{name: "no actor", ctx: context.Background(), wantErr: ErrNoActor},
		{name: "invalid reason", ctx: user, opts: []EventOption{WithReason("Not A Token")}, wantErr: ErrInvalidReason},
		{
			name:    "never split",
			ctx:     user,
			opts:    []EventOption{WithChanges(MembersChange("members", manyIDs(2000), nil))},
			wantErr: ErrTooLarge,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			events, err := b.NewRefusal(tt.ctx, refusalType, testTarget, tt.opts...)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, events)
				if tt.wantErr == ErrTooLarge {
					assert.Equal(t, int64(1), errs()[eventErrorTooLarge])
				}
				return
			}
			require.NoError(t, err)
			require.Len(t, events, 1)
			e := events[0]
			require.NotNil(t, e.refusal, "a refusal is marked")
			assert.Equal(t, OutcomeDenied, e.Outcome)
			assert.Equal(t, EventSource{Type: SourceTypeLocal, Value: testPod}, e.Source)
			line := decode(t, render(t, events)[0])
			assert.NotContains(t, string(mustJSON(t, line)), "refusal", "the mark is never logged")
		})
	}
}

func manyIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("member-%04d-%s", i, strings.Repeat("x", 16))
	}
	return ids
}

func TestNewEvent_NotMarkedAsRefusal(t *testing.T) {
	t.Parallel()
	b, _ := newTestBuilder(t)
	events := mustBuild(userCtx(), t, b)
	assert.Nil(t, events[0].refusal)
}

func TestRefusalLimiter_AuthenticatedKeySummarised(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		for range 20 {
			h.refuse(ctx, refusalType, testTarget, WithReason(refusalReason))
			time.Sleep(2 * time.Second)
		}
		require.Len(t, h.lines(), 1, "only the first refusal is written in the window")

		closeWindows()
		lines := h.lines()
		require.Len(t, lines, 2)
		first, summary := lines[0], lines[1]

		extra := extraOf(summary)
		assert.Equal(t, float64(19), extra[MetadataExtraKeySuppressed])
		assert.Equal(t, refusalReason, extra[MetadataExtraKeyReason])
		assert.Equal(t, float64(SchemaVersion), extra[MetadataExtraKeySchemaVersion])
		assert.NotContains(t, extra, MetadataExtraKeyRequestID, "a summary has no request id")
		assert.Equal(t, "req-u-1", extraOf(first)[MetadataExtraKeyRequestID])
		for _, key := range []string{"type", "outcome", "subjects", "target", "component", "source"} {
			assert.Equal(t, first[key], summary[key], key)
		}
		assert.NotEqual(t, first["audit_id"], summary["audit_id"])
	})
}

func TestRefusalLimiter_SingleRefusalNoSummary(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		h.refuse(refusalUserCtx("u-1"), refusalType, testTarget, WithReason(refusalReason))
		closeWindows()
		assert.Len(t, h.lines(), 1)
		assert.Empty(t, h.summaries())
		assert.Zero(t, storedKeys(h.l), "the window's state is freed")
	})
}

// TestRefusalLimiter_KeyParts checks that each part of the key, and only
// those, separates two refusals.
func TestRefusalLimiter_KeyParts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		ctx       context.Context
		eventType string
		target    Target
		reason    string
		wantLines int
	}{
		{name: "same key", ctx: refusalUserCtx("u-1"), eventType: refusalType, target: testTarget, reason: refusalReason, wantLines: 1},
		{name: "other actor", ctx: refusalUserCtx("u-2"), eventType: refusalType, target: testTarget, reason: refusalReason, wantLines: 2},
		{
			name:      "other kind, same id",
			ctx:       ContextWithActor(context.Background(), NewServiceAccountActor("u-1")),
			eventType: refusalType, target: testTarget, reason: refusalReason, wantLines: 2,
		},
		{
			name:      "same id, other issuer",
			ctx:       ContextWithActor(context.Background(), NewUserActor("u-1", "https://other-issuer.example.com")),
			eventType: refusalType, target: testTarget, reason: refusalReason, wantLines: 2,
		},
		{name: "other type", ctx: refusalUserCtx("u-1"), eventType: "widgets.widget.update", target: testTarget, reason: refusalReason, wantLines: 2},
		{name: "other reason", ctx: refusalUserCtx("u-1"), eventType: refusalType, target: testTarget, reason: "not_found", wantLines: 2},
		{
			name: "other target", ctx: refusalUserCtx("u-1"), eventType: refusalType,
			target: Target{Type: testTargetType, ID: "w-2"}, reason: refusalReason, wantLines: 2,
		},
		{
			name: "same target id, other target type", ctx: refusalUserCtx("u-1"), eventType: refusalType,
			target: Target{Type: "gadget", ID: testTargetID}, reason: refusalReason, wantLines: 2,
		},
		{
			name: "same target id, other name", ctx: refusalUserCtx("u-1"), eventType: refusalType,
			target: Target{Type: testTargetType, ID: testTargetID, Name: "renamed"}, reason: refusalReason, wantLines: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := newRefusalHarness(t)
				h.refuse(refusalUserCtx("u-1"), refusalType, testTarget, WithReason(refusalReason))
				h.refuse(tt.ctx, tt.eventType, tt.target, WithReason(tt.reason))
				assert.Len(t, h.lines(), tt.wantLines)
			})
		})
	}
}

func TestRefusalLimiter_DistinctTargetsAllRecorded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		for i := range 50 {
			h.refuse(ctx, refusalType, Target{Type: testTargetType, ID: fmt.Sprintf("w-%d", i)}, WithReason(refusalReason))
		}
		require.Len(t, h.lines(), 50)

		// The whole anonymous budget is still there.
		for i := range AnonymousRefusalBudget - 1 {
			h.refuse(anonCtx(i), anonType, tokenTarget, WithReason("invalid_token"))
		}
		assert.Len(t, h.lines(), 50+AnonymousRefusalBudget-1)
		closeWindows()
		assert.Empty(t, h.summaries())
	})
}

func TestRefusalLimiter_KeyUsesFullTargetID(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		prefix := strings.Repeat("p", MaxActorStringBytes)
		targets := []Target{
			{Type: testTargetType, ID: prefix + "-first"},
			{Type: testTargetType, ID: prefix + "-second"},
		}
		for range 2 {
			for _, target := range targets {
				h.refuse(ctx, refusalType, target, WithReason(refusalReason))
			}
		}
		lines := h.lines()
		require.Len(t, lines, 2, "each target is its own key")
		assert.Equal(t, lines[0]["target"], lines[1]["target"], "the written ids are cut to the same value")

		closeWindows()
		summaries := h.summaries()
		require.Len(t, summaries, 2)
		for _, s := range summaries {
			assert.Equal(t, float64(1), extraOf(s)[MetadataExtraKeySuppressed])
			assert.NotEmpty(t, extraOf(s)[MetadataExtraKeyTruncated], "the summary keeps the target id's cut record")
		}
	})
}

func TestRefusalLimiter_UnmarkedNeverLimited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		for range 1000 {
			h.event(ctx, refusalType, OutcomeDenied, WithReason(refusalReason))
			h.event(ctx, refusalType, OutcomeError, WithReason("unavailable"))
		}
		assert.Len(t, h.lines(), 2000)
		closeWindows()
		assert.Len(t, h.lines(), 2000)
		byRecorded, _ := h.refusalCounts()
		assert.Empty(t, byRecorded, "an unmarked event is not a refusal")

		// Not even after Close.
		require.NoError(t, h.l.Close())
		h.event(ctx, refusalType, OutcomeSuccess)
		assert.Len(t, h.lines(), 2001)
	})
}

func TestRefusalLimiter_AnonymousBudget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		for i := range 1000 {
			h.refuse(anonCtx(i), anonType, tokenTarget, WithReason("invalid_token"))
			time.Sleep(50 * time.Millisecond)
		}
		lines := h.lines()
		require.Len(t, lines, AnonymousRefusalBudget-1)
		issuers, fingerprints := map[any]bool{}, map[any]bool{}
		for _, line := range lines {
			s := subjectsOf(line)
			issuers[s[SubjectKeyIssuer]] = true
			fingerprints[s[SubjectKeyTokenFingerprint]] = true
		}
		assert.Len(t, issuers, AnonymousRefusalBudget-1, "each event keeps its own issuer")
		assert.Len(t, fingerprints, AnonymousRefusalBudget-1, "each event keeps its own fingerprint")

		closeWindows()
		lines = h.lines()
		require.Len(t, lines, AnonymousRefusalBudget)
		overflow := lines[len(lines)-1]
		assert.Equal(t, RefusalOverflowEventType, overflow["type"])
		assert.Equal(t, OutcomeDenied, overflow["outcome"])
		assert.Equal(t, map[string]any{SubjectKeyPrincipalKind: string(PrincipalKindAnonymous)}, subjectsOf(overflow),
			"the overflow summary's actor is anonymous with no issuer")
		assert.Equal(t, float64(901), extraOf(overflow)[MetadataExtraKeySuppressed])
		assert.NotContains(t, extraOf(overflow), MetadataExtraKeyRequestID)
		assert.Equal(t, testComponent, overflow["component"])

		// The next window has a fresh budget.
		h.refuse(anonCtx(0), anonType, tokenTarget, WithReason("invalid_token"))
		assert.Len(t, h.lines(), AnonymousRefusalBudget+1)
	})
}

func TestRefusalLimiter_OverflowCountsByType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		types     int
		perType   int
		wantOther bool
	}{
		{name: "one type", types: 1, perType: 300},
		{name: "several types", types: 5, perType: 60},
		{name: "more types than the cap", types: maxOverflowTypes + 10, perType: 10, wantOther: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := newRefusalHarness(t)
				n := 0
				for range tt.perType {
					for ti := range tt.types {
						h.refuse(anonCtx(n), fmt.Sprintf("auth.token_%d.verify", ti), tokenTarget)
						n++
					}
				}
				closeWindows()
				summaries := h.summaries()
				require.Len(t, summaries, 1)
				extra := extraOf(summaries[0])
				byType, ok := extra[MetadataExtraKeySuppressedByType].(map[string]any)
				require.True(t, ok)
				var sum float64
				for _, v := range byType {
					sum += v.(float64)
				}
				assert.Equal(t, extra[MetadataExtraKeySuppressed], sum)
				assert.Equal(t, float64(n-(AnonymousRefusalBudget-1)), sum)
				assert.LessOrEqual(t, len(byType), maxOverflowTypes+1)
				_, hasOther := byType[overflowOtherType]
				assert.Equal(t, tt.wantOther, hasOther)
			})
		})
	}
}

func TestRefusalLimiter_NoClientAddress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		network := WithSource(EventSource{Type: SourceTypeNetwork, Value: "203.0.113.7"})
		user := refusalUserCtx("u-1")
		h.refuse(user, refusalType, testTarget, network)
		h.refuse(user, refusalType, testTarget, network)
		for i := range AnonymousRefusalBudget + 5 {
			h.refuse(anonCtx(i), anonType, tokenTarget, network)
			// An anonymous event built with NewEvent is limited too, and
			// loses its network source, on a copy: the caller's event keeps it.
			events, err := h.b.NewEvent(anonCtx(i), anonType, testTarget, OutcomeError, network)
			require.NoError(t, err)
			h.l.LogEvents(anonCtx(i), events)
			assert.Equal(t, SourceTypeNetwork, events[0].Source.Type, "the caller's event is not modified")
		}
		closeWindows()
		lines := h.lines()
		require.NotEmpty(t, h.summaries())
		for _, line := range lines {
			source, _ := line["source"].(map[string]any)
			assert.Equal(t, SourceTypeLocal, source["type"])
			assert.Equal(t, testPod, source["value"])
		}
	})
}

func TestRefusalLimiter_AnonymousErrorsShareBudget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		errors    int
		refusals  int
		wantLines int
	}{
		{name: "errors only", errors: 200, wantLines: AnonymousRefusalBudget},
		{name: "errors then refusals", errors: 50, refusals: 100, wantLines: AnonymousRefusalBudget},
		{name: "within budget", errors: 40, refusals: 40, wantLines: 80},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := newRefusalHarness(t)
				for i := range tt.errors {
					h.event(anonCtx(i), anonType, OutcomeError, WithReason("unavailable"))
				}
				for i := range tt.refusals {
					h.refuse(anonCtx(i), anonType, tokenTarget, WithReason("invalid_token"))
				}
				closeWindows()
				assert.Len(t, h.lines(), tt.wantLines)
				byRecorded, _ := h.refusalCounts()
				assert.Equal(t, int64(tt.errors+tt.refusals), byRecorded[true]+byRecorded[false])
			})
		})
	}
}

func TestRefusalLimiter_SplitAnonymousSetCountsEveryLine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		for i := range AnonymousRefusalBudget - 3 {
			h.refuse(anonCtx(i), anonType, tokenTarget)
		}
		// A three-line set does not fit in the two lines left before the
		// summary's slot, so it is suppressed whole.
		events, err := h.b.NewEvent(anonCtx(0), anonType, testTarget, OutcomeDenied,
			WithChanges(MembersChange("members", manyIDs(1500), nil)))
		require.NoError(t, err)
		require.Greater(t, len(events), 2)
		h.l.LogEvents(anonCtx(0), events)
		h.l.LogEvents(anonCtx(0), nil)
		closeWindows()
		lines := h.lines()
		assert.Len(t, lines, AnonymousRefusalBudget-2)
		assert.Equal(t, float64(1), extraOf(lines[len(lines)-1])[MetadataExtraKeySuppressed])
	})
}

// TestRefusalLimiter_SplitAnonymousSetIsOneRefusal checks that a written
// split anonymous set takes one budget line per event but is counted as one
// refusal.
func TestRefusalLimiter_SplitAnonymousSetIsOneRefusal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		events, err := h.b.NewEvent(anonCtx(0), anonType, testTarget, OutcomeDenied,
			WithChanges(MembersChange("members", manyIDs(1500), nil)))
		require.NoError(t, err)
		parts := len(events)
		require.Greater(t, parts, 1)
		h.l.LogEvents(anonCtx(0), events)
		require.Len(t, h.lines(), parts, "the set is written whole")

		// The set used parts lines of the budget.
		for i := range AnonymousRefusalBudget {
			h.refuse(anonCtx(i+1), anonType, tokenTarget)
		}
		closeWindows()
		assert.Len(t, h.lines(), AnonymousRefusalBudget)

		byRecorded, _ := h.refusalCounts()
		assert.Equal(t, int64(1+AnonymousRefusalBudget), byRecorded[true]+byRecorded[false])
		assert.Equal(t, int64(1+AnonymousRefusalBudget-1-parts), byRecorded[true],
			"the split set counts once, and each single-line refusal once")
	})
}

func TestRefusalLimiter_CounterCountsEveryRefusal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		refusals := 0
		for i := range 30 {
			// Three users, five targets: repeated keys.
			ctx := refusalUserCtx(fmt.Sprintf("u-%d", i%3))
			h.refuse(ctx, refusalType, Target{Type: testTargetType, ID: fmt.Sprintf("w-%d", i%5)}, WithReason(refusalReason))
			refusals++
		}
		for i := range 150 {
			h.refuse(anonCtx(i), anonType, tokenTarget)
			refusals++
		}
		for range 10 {
			h.event(refusalUserCtx("u-1"), refusalType, OutcomeDenied) // not a refusal
		}
		written := len(h.lines()) - 10
		closeWindows()

		byRecorded, byType := h.refusalCounts()
		assert.Equal(t, int64(refusals), byRecorded[true]+byRecorded[false])
		assert.Equal(t, int64(written), byRecorded[true], "recorded=true counts the refusal events written")
		assert.Equal(t, int64(len(h.lines())-10-len(h.summaries())), byRecorded[true], "summaries are not counted")
		assert.Equal(t, map[string]int64{refusalType: 30, anonType: 150}, byType)
	})
}

func TestRefusalLimiter_SummaryOnWindowCloseWithoutTraffic(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		start := time.Now()
		h.refuse(ctx, refusalType, testTarget, WithReason(refusalReason))
		h.refuse(ctx, refusalType, testTarget, WithReason(refusalReason))
		for range AnonymousRefusalBudget + 1 {
			h.refuse(anonCtx(0), anonType, tokenTarget)
		}

		time.Sleep(RefusalWindow - time.Second)
		synctest.Wait()
		assert.Empty(t, h.summaries(), "no summary before the window closes")

		time.Sleep(time.Second)
		synctest.Wait()
		summaries := h.summaries()
		require.Len(t, summaries, 2)
		for _, s := range summaries {
			loggedAt, err := time.Parse(time.RFC3339Nano, s["logged_at"].(string))
			require.NoError(t, err)
			assert.True(t, loggedAt.Equal(start.Add(RefusalWindow)), "written at the window's close")
		}
		assert.Zero(t, storedKeys(h.l))
	})
}

func TestRefusalLimiter_ExpiredWindowClosedByNextRefusal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		h.refuse(ctx, refusalType, testTarget)
		h.refuse(ctx, refusalType, testTarget)
		// Move the limiter's clock past the window's close while the fake
		// clock, and so the timer, stays before it: the next refusal must
		// close the window itself.
		h.l.mu.Lock()
		h.l.now = func() time.Time { return time.Now().Add(RefusalWindow) }
		h.l.mu.Unlock()
		h.refuse(ctx, refusalType, testTarget)

		lines := h.lines()
		require.Len(t, lines, 3, "first refusal, the expired window's summary, then the next window's first refusal")
		assert.Equal(t, float64(1), extraOf(lines[1])[MetadataExtraKeySuppressed])
		assert.NotContains(t, extraOf(lines[2]), MetadataExtraKeySuppressed)
		assert.Equal(t, 1, storedKeys(h.l), "only the new window is stored")
	})
}

func TestRefusalLimiter_CloseFlushesSummaries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		for u := range 3 {
			ctx := refusalUserCtx(fmt.Sprintf("u-%d", u))
			for range 4 {
				h.refuse(ctx, refusalType, testTarget)
			}
		}
		for i := range AnonymousRefusalBudget + 10 {
			h.refuse(anonCtx(i), anonType, tokenTarget)
		}
		require.Empty(t, h.summaries())

		require.NoError(t, h.l.Close())
		require.Len(t, h.summaries(), 4, "three key summaries and the overflow summary")
		assert.Zero(t, storedKeys(h.l))
		before := len(h.lines())

		// A refusal after Close writes nothing and is counted as not recorded.
		_, beforeByType := h.refusalCounts()
		h.refuse(refusalUserCtx("u-9"), "widgets.widget.archive", testTarget)
		h.refuse(anonCtx(0), anonType, tokenTarget)
		assert.Len(t, h.lines(), before)
		byRecorded, byType := h.refusalCounts()
		assert.Equal(t, int64(1), byType["widgets.widget.archive"])
		assert.Equal(t, beforeByType[anonType]+1, byType[anonType])
		assert.Equal(t, int64(3+AnonymousRefusalBudget-1), byRecorded[true])

		require.NoError(t, h.l.Close(), "Close is idempotent")
		closeWindows()
		assert.Len(t, h.lines(), before)
	})
}

func TestRefusalLimiter_StateBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newRefusalHarness(t)
		ctx := refusalUserCtx("u-1")
		target := func(i int) Target { return Target{Type: testTargetType, ID: fmt.Sprintf("w-%d", i)} }
		const keys = 2 * MaxRefusalKeys
		for i := range keys {
			h.refuse(ctx, refusalType, target(i))
		}
		assert.Len(t, h.lines(), keys, "every first refusal is written")
		assert.Equal(t, MaxRefusalKeys, storedKeys(h.l))

		// A key past the bound has no window, so a repeat is written too
		// and nothing is hidden; a stored key's repeat is suppressed.
		h.refuse(ctx, refusalType, target(keys-1))
		h.refuse(ctx, refusalType, target(0))
		assert.Len(t, h.lines(), keys+1)
		assert.Equal(t, MaxRefusalKeys, storedKeys(h.l))

		closeWindows()
		assert.Zero(t, storedKeys(h.l))
		assert.Len(t, h.summaries(), 1)
	})
}

func TestRefusalLimiter_Concurrent(t *testing.T) {
	t.Parallel()
	const goroutines = 64

	// send sends one goroutine's share: refusals over a few shared keys, its
	// own key, anonymous refusals and unmarked events.
	send := func(h *refusalHarness, g int) {
		for i := range 20 {
			h.refuse(refusalUserCtx(fmt.Sprintf("u-%d", i%4)), refusalType, testTarget)
			h.refuse(refusalUserCtx(fmt.Sprintf("own-%d", g)), refusalType, testTarget)
			h.refuse(anonCtx(g*100+i), anonType, tokenTarget)
			h.event(refusalUserCtx("u-1"), refusalType, OutcomeDenied)
		}
	}
	run := func(t *testing.T, concurrent bool) (lines, summaries int, byRecorded map[bool]int64) {
		t.Helper()
		synctest.Test(t, func(t *testing.T) {
			h := newRefusalHarness(t)
			var wg sync.WaitGroup
			for g := range goroutines {
				if concurrent {
					wg.Go(func() { send(h, g) })
				} else {
					send(h, g)
				}
			}
			wg.Wait()
			closeWindows()
			lines, summaries = len(h.lines()), len(h.summaries())
			byRecorded, _ = h.refusalCounts()
		})
		return lines, summaries, byRecorded
	}

	serialLines, serialSummaries, serialCounts := run(t, false)
	lines, summaries, counts := run(t, true)
	assert.Equal(t, serialLines, lines)
	assert.Equal(t, serialSummaries, summaries)
	assert.Equal(t, serialCounts, counts)
	assert.Equal(t, int64(goroutines*20*3), counts[true]+counts[false])
}

func storedKeys(l *RefusalLimiter) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.keys)
}

func TestNewRefusalLimiter_Defaults(t *testing.T) {
	t.Parallel()
	l := NewRefusalLimiter(slog.New(slog.DiscardHandler), testComponent, WithRefusalMeterProvider(nil))
	defer func() { require.NoError(t, l.Close()) }()
	assert.Equal(t, SourceTypeLocal, l.source.Type)
	assert.NotNil(t, l.refusals)
}

func TestRefusalLimiter_SourceNameCapped(t *testing.T) {
	t.Parallel()
	l := NewRefusalLimiter(slog.New(slog.DiscardHandler), testComponent,
		WithRefusalSourceName(strings.Repeat("h", 2*MaxActorStringBytes)))
	defer func() { require.NoError(t, l.Close()) }()
	assert.LessOrEqual(t, len(l.source.Value), MaxActorStringBytes)
}
