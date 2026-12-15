// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	testComponent      = "example-service"
	testType           = "widgets.widget.update"
	testIssuer         = "https://issuer.example.com"
	testUserID         = "u-1"
	testTargetID       = "w-1"
	testTenant         = "t-1"
	testSCIMIssuer     = "scim-1"
	testTargetType     = "widget"
	testServiceAccount = "sa-1"
	testTenantKey      = "tenant"
	keyNote            = "note"
	keyTags            = "tags"
	valueFast          = "fast"
	keyMode            = "mode"
	outcomeUnknown     = "unknown"
	valueSpoofed       = "spoofed"
)

var testTarget = Target{Type: testTargetType, ID: testTargetID, Name: "Blue widget"}

// newTestBuilder returns a builder with a manual metric reader, and a function
// that reads the error counter by reason.
func newTestBuilder(t *testing.T, opts ...BuilderOption) (*EventBuilder, func() map[string]int64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	opts = append([]BuilderOption{WithBuilderMeterProvider(mp), WithSourceName("example-pod")}, opts...)
	b := NewEventBuilder(testComponent, opts...)
	return b, func() map[string]int64 {
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		out := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name != EventErrorsMetricName {
					continue
				}
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok)
				for _, dp := range sum.DataPoints {
					reason, _ := dp.Attributes.Value("reason")
					out[reason.AsString()] += dp.Value
				}
			}
		}
		return out
	}
}

func userCtx() context.Context {
	ctx := ContextWithActor(context.Background(), NewUserActor("u-123", testIssuer))
	return ContextWithRequestID(ctx, "req-1")
}

// render logs events through the audit handler middleware and returns each
// line, newline included.
func render(t *testing.T, events []*AuditEvent) [][]byte {
	t.Helper()
	var buf bytes.Buffer
	logger := slog.New(HandlerMiddleware(WithWriter(&buf))(slog.NewTextHandler(io.Discard, nil)))
	for _, e := range events {
		e.LogTo(context.Background(), logger, LevelAudit)
	}
	lines := bytes.SplitAfter(buf.Bytes(), []byte("\n"))
	require.Empty(t, lines[len(lines)-1])
	lines = lines[:len(lines)-1]
	require.Len(t, lines, len(events))
	return lines
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(line, &m))
	return m
}

func mustBuild(ctx context.Context, t *testing.T, b *EventBuilder, opts ...EventOption) []*AuditEvent {
	t.Helper()
	events, err := b.NewEvent(ctx, testType, testTarget, OutcomeSuccess, opts...)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	return events
}

func truncations(e *AuditEvent) []truncation {
	tr, _ := e.Metadata.Extra[MetadataExtraKeyTruncated].([]truncation)
	return tr
}

func findTruncation(e *AuditEvent, field string) (truncation, bool) {
	for _, tr := range truncations(e) {
		if tr.Field == field {
			return tr, true
		}
	}
	return truncation{}, false
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestNewEvent_SubjectsPerPrincipalKind(t *testing.T) {
	t.Parallel()

	optional := []ActorOption{
		WithActorDisplayName("Alice"),
		WithActorClientID("cli"),
		WithActorClientInfo("example-client", "1.2.3"),
	}
	tests := []struct {
		name  string
		actor Actor
		want  map[string]string
	}{
		{
			name:  "user",
			actor: NewUserActor(testUserID, testIssuer),
			want:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindUser), SubjectKeyUserID: testUserID, SubjectKeyIssuer: testIssuer},
		},
		{
			name:  "service account",
			actor: NewServiceAccountActor(testServiceAccount),
			want:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindServiceAccount), SubjectKeyUserID: testServiceAccount},
		},
		{
			name:  "scim issuer",
			actor: NewSCIMIssuerActor(testSCIMIssuer, "fp-abc"),
			want: map[string]string{
				SubjectKeyPrincipalKind: string(PrincipalKindSCIMIssuer), SubjectKeyUserID: testSCIMIssuer, SubjectKeyIssuer: testSCIMIssuer, "token_fingerprint": "fp-abc",
			},
		},
		{
			name:  "system",
			actor: NewSystemActor("jobs.cleanup"),
			want:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindSystem), SubjectKeyUserID: "jobs.cleanup"},
		},
		{
			name:  "anonymous",
			actor: NewAnonymousActor(),
			want:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindAnonymous)},
		},
		{
			name:  "anonymous keeps what the caller presented",
			actor: NewAnonymousActor(WithActorIssuer(testSCIMIssuer), WithActorTokenFingerprint("fp-x")),
			want:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindAnonymous), SubjectKeyIssuer: testSCIMIssuer, "token_fingerprint": "fp-x"},
		},
		{
			name:  "user with every optional field",
			actor: NewUserActor(testUserID, testIssuer, optional...),
			want: map[string]string{
				SubjectKeyPrincipalKind: string(PrincipalKindUser), SubjectKeyUserID: testUserID, SubjectKeyIssuer: testIssuer, SubjectKeyUser: "Alice",
				"client_id": "cli", "client_name": "example-client", "client_version": "1.2.3",
			},
		},
		{
			name:  "service account with issuer option",
			actor: NewServiceAccountActor(testServiceAccount, WithActorIssuer(testIssuer)),
			want:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindServiceAccount), SubjectKeyUserID: testServiceAccount, SubjectKeyIssuer: testIssuer},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t)
			ctx := ContextWithActor(context.Background(), tt.actor)
			outcome := OutcomeSuccess
			if tt.actor.Kind() == PrincipalKindAnonymous {
				outcome = OutcomeDenied
			}
			events, err := b.NewEvent(ctx, testType, testTarget, outcome)
			require.NoError(t, err)
			require.Len(t, events, 1)
			assert.Equal(t, tt.want, events[0].Subjects)

			line := decode(t, render(t, events)[0])
			assert.Equal(t, len(tt.want), len(line["subjects"].(map[string]any)))
		})
	}
}

func TestNewEvent_NoActorIsErrorAndCounted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ctx  context.Context
	}{
		{name: "no actor", ctx: context.Background()},
		{name: "zero actor", ctx: ContextWithActor(context.Background(), Actor{})},
		{name: "user without id", ctx: ContextWithActor(context.Background(), NewUserActor("", testIssuer))},
		{name: "system without name", ctx: ContextWithActor(context.Background(), NewSystemActor(""))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, counts := newTestBuilder(t)
			events, err := b.NewEvent(tt.ctx, testType, testTarget, OutcomeSuccess)
			require.ErrorIs(t, err, ErrNoActor)
			assert.Nil(t, events)
			assert.Equal(t, map[string]int64{eventErrorNoActor: 1}, counts())
		})
	}
}

func TestNewEvent_AnonymousOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		outcome string
		open    bool
		wantErr bool
	}{
		{name: "denied", outcome: OutcomeDenied},
		{name: "error", outcome: OutcomeError},
		{name: "success without the open endpoint mark", outcome: OutcomeSuccess, wantErr: true},
		{name: "failure", outcome: OutcomeFailure, wantErr: true},
		{name: "success on an open endpoint", outcome: OutcomeSuccess, open: true},
		{name: "denied on an open endpoint", outcome: OutcomeDenied, open: true},
		{name: "error on an open endpoint", outcome: OutcomeError, open: true},
		{name: "failure on an open endpoint", outcome: OutcomeFailure, open: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, counts := newTestBuilder(t)
			ctx := ContextWithActor(context.Background(), NewAnonymousActor())
			opts := []EventOption{WithReason("invalid_token")}
			if tt.open {
				opts = append(opts, WithOpenEndpoint())
			}
			events, err := b.NewEvent(ctx, "auth.token.verify", testTarget, tt.outcome, opts...)
			if !tt.wantErr {
				require.NoError(t, err)
				require.Len(t, events, 1)
				assert.Equal(t, tt.outcome, events[0].Outcome)
				open, present := events[0].Metadata.Extra[MetadataExtraKeyOpenEndpoint]
				assert.Equal(t, tt.open, present, "the mark is written only with WithOpenEndpoint")
				if tt.open {
					assert.Equal(t, true, open)
				}
				assert.Empty(t, counts())
				return
			}
			require.ErrorIs(t, err, ErrAnonymousInvalidOutcome)
			assert.Nil(t, events)
			assert.Equal(t, map[string]int64{eventErrorAnonymousInvalidOutcome: 1}, counts())
		})
	}
}

func TestNewEvent_EnricherNeverSetsContractKeys(t *testing.T) {
	t.Parallel()

	// The contract keys are listed here, not taken from the package, so
	// removing one from the package's set fails this test.
	contractKeys := strings.Fields("user_id principal_kind user issuer client_id client_name client_version token_fingerprint")
	enricher := func(context.Context) map[string]string {
		m := map[string]string{testTenantKey: testTenant, "": "empty key"}
		for _, k := range contractKeys {
			m[k] = "from-enricher"
		}
		return m
	}
	tests := []struct {
		name    string
		actor   Actor
		outcome string
		want    map[string]string
	}{
		{
			name:    "user keeps its own keys",
			actor:   NewUserActor(testUserID, testIssuer),
			outcome: OutcomeSuccess,
			want:    map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindUser), SubjectKeyUserID: testUserID, SubjectKeyIssuer: testIssuer, testTenantKey: testTenant},
		},
		{
			// A service account sets none of the optional keys, so each one
			// the enricher returns would show if it were not dropped.
			name:    "service account gets no optional key",
			actor:   NewServiceAccountActor(testServiceAccount),
			outcome: OutcomeSuccess,
			want: map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindServiceAccount), SubjectKeyUserID: testServiceAccount,
				testTenantKey: testTenant},
		},
		{
			name:    "anonymous gets no user_id",
			actor:   NewAnonymousActor(),
			outcome: OutcomeDenied,
			want:    map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindAnonymous), testTenantKey: testTenant},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t, WithSubjectEnricher(enricher))
			ctx := ContextWithActor(context.Background(), tt.actor)
			events, err := b.NewEvent(ctx, testType, testTarget, tt.outcome)
			require.NoError(t, err)
			assert.Equal(t, tt.want, events[0].Subjects)
		})
	}
}

func TestNewEvent_EnricherOutputBounded(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("v", 300)
	longKey := strings.Repeat("k", 300)
	tests := []struct {
		name        string
		enriched    map[string]string
		wantKept    []string
		wantCount   int
		wantDropped []string
		wantCut     []string
	}{
		{
			name: "keys past the first 16 in sorted order are dropped",
			enriched: func() map[string]string {
				m := map[string]string{}
				for i := 0; i < 20; i++ {
					m[fmt.Sprintf("key%02d", i)] = "v"
				}
				return m
			}(),
			wantKept:    []string{"key00", "key15"},
			wantCount:   3 + 16,
			wantDropped: []string{"subjects.key16", "subjects.key17", "subjects.key18", "subjects.key19"},
		},
		{
			name:      "long values are cut",
			enriched:  map[string]string{keyNote: long},
			wantKept:  []string{keyNote},
			wantCount: 3 + 1,
			wantCut:   []string{"subjects.note"},
		},
		{
			name:        "overlong keys are dropped",
			enriched:    map[string]string{longKey: "v", "ok": "v"},
			wantKept:    []string{"ok"},
			wantCount:   3 + 1,
			wantDropped: []string{"subjects." + strings.Repeat("k", maxExtraKeyBytes)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t, WithSubjectEnricher(func(context.Context) map[string]string { return tt.enriched }))
			e := mustBuild(userCtx(), t, b)[0]
			for _, k := range tt.wantKept {
				assert.Contains(t, e.Subjects, k)
				assert.LessOrEqual(t, len(e.Subjects[k]), MaxActorStringBytes)
			}
			assert.Len(t, e.Subjects, tt.wantCount)
			for _, f := range tt.wantDropped {
				tr, ok := findTruncation(e, f)
				require.True(t, ok, "missing drop record for %s", f)
				assert.True(t, tr.Dropped)
			}
			for _, f := range tt.wantCut {
				tr, ok := findTruncation(e, f)
				require.True(t, ok, "missing cut record for %s", f)
				assert.False(t, tr.Dropped)
				assert.Equal(t, len(long), tr.Length)
				assert.Equal(t, digest(long), tr.SHA256)
			}
		})
	}
}

func TestNewEvent_ActorStringCapped(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
	}{
		{name: "ascii", value: strings.Repeat("a", 400)},
		{name: "multibyte rune at the boundary", value: strings.Repeat("a", 255) + strings.Repeat("é", 50)},
		{name: "four byte runes", value: strings.Repeat("😀", 100)},
		// JSON escapes these, so the cap counts each in its encoded size.
		{name: "control characters", value: strings.Repeat("\x01", 400)},
		{name: "invalid utf-8", value: strings.Repeat("\xff", 400)},
		{name: "html characters", value: strings.Repeat("<", 400)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t)
			ctx := ContextWithActor(context.Background(), NewUserActor(tt.value, testIssuer, WithActorDisplayName(tt.value)))
			ctx = ContextWithRequestID(ctx, "req-1")
			e := mustBuild(ctx, t, b)[0]
			for _, key := range []string{SubjectKeyUserID, SubjectKeyUser} {
				got := e.Subjects[key]
				// Measure with encoding/json, not the helper the cut uses.
				encoded := len(jsonString(got)) - len(`""`)
				assert.LessOrEqual(t, encoded, MaxActorStringBytes)
				if utf8.ValidString(tt.value) {
					assert.Greater(t, encoded, MaxActorStringBytes-6, "a value is cut to its cap, no further")
				} else {
					// Each invalid byte is counted at its worst case, the six
					// bytes of an escaped replacement character.
					assert.Len(t, got, MaxActorStringBytes/6)
				}
				assert.True(t, strings.HasPrefix(tt.value, got))
				if utf8.ValidString(tt.value) {
					assert.True(t, utf8.ValidString(got), "cut is not at a rune boundary")
				}
				tr, ok := findTruncation(e, "subjects."+key)
				require.True(t, ok)
				assert.Equal(t, len(tt.value), tr.Length)
				assert.Equal(t, digest(tt.value), tr.SHA256)
			}
			_, ok := findTruncation(e, "subjects.issuer")
			assert.False(t, ok, "short values are not recorded")
		})
	}
}

func TestNewEvent_RejectsUnboundedOutcomeAndReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		outcome    string
		reason     string
		wantErr    error
		wantReason string
	}{
		{name: "unknown outcome", outcome: "unknown", wantErr: ErrInvalidOutcome, wantReason: eventErrorInvalidOutcome},
		{name: "empty outcome", outcome: "", wantErr: ErrInvalidOutcome, wantReason: eventErrorInvalidOutcome},
		{name: "capitalised outcome", outcome: "Success", wantErr: ErrInvalidOutcome, wantReason: eventErrorInvalidOutcome},
		{name: "free text reason", outcome: OutcomeFailure, reason: "row not found", wantErr: ErrInvalidReason,
			wantReason: eventErrorInvalidReason},
		{name: "camel case reason", outcome: OutcomeFailure, reason: "notFound", wantErr: ErrInvalidReason,
			wantReason: eventErrorInvalidReason},
		{name: "trailing underscore", outcome: OutcomeFailure, reason: "not_", wantErr: ErrInvalidReason,
			wantReason: eventErrorInvalidReason},
		{name: "reason over 64 bytes", outcome: OutcomeFailure, reason: strings.Repeat("a", 65), wantErr: ErrInvalidReason,
			wantReason: eventErrorInvalidReason},
		{name: "reason of 64 bytes", outcome: OutcomeFailure, reason: strings.Repeat("a", 64)},
		{name: "snake case reason", outcome: OutcomeFailure, reason: "not_found"},
		{name: "reason with digits", outcome: OutcomeError, reason: "http_503"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, counts := newTestBuilder(t)
			events, err := b.NewEvent(userCtx(), testType, testTarget, tt.outcome, WithReason(tt.reason))
			if tt.wantErr == nil {
				require.NoError(t, err)
				assert.Equal(t, tt.reason, events[0].Metadata.Extra[MetadataExtraKeyReason])
				assert.Empty(t, counts())
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, events)
			assert.Equal(t, map[string]int64{tt.wantReason: 1}, counts())
		})
	}
}

func TestNewEvent_ComponentExtraBounded(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", 300)
	tests := []struct {
		name        string
		extra       map[string]any
		want        map[string]any
		wantDropped []string
		wantCut     []string
	}{
		{
			name:  "scalar values kept",
			extra: map[string]any{MetadataExtraKeyDuration: 12, "cached": true, keyMode: valueFast, "nothing": nil},
			want:  map[string]any{MetadataExtraKeyDuration: 12, "cached": true, keyMode: valueFast, "nothing": nil},
		},
		{
			name: "reserved keys dropped",
			extra: map[string]any{
				"reason": "x", "request_id": "spoofed", "cause": "c", "changes": "c", "truncated": "t",
				"part": 9, "parts": 9, "schema_version": 2, "suppressed": 5, keyMode: valueFast,
			},
			want: map[string]any{keyMode: valueFast},
		},
		{
			name:    "long string cut",
			extra:   map[string]any{keyNote: long},
			want:    map[string]any{keyNote: long[:MaxActorStringBytes]},
			wantCut: []string{"metadata.extra.note"},
		},
		{
			name:  "small composite kept as its encoding",
			extra: map[string]any{keyTags: []string{"a", "b"}},
			want:  map[string]any{keyTags: json.RawMessage(`["a","b"]`)},
		},
		{
			name:  "composite over 256 bytes kept whole within the budget",
			extra: map[string]any{keyTags: map[string]string{"provenance": long}},
			want:  map[string]any{keyTags: json.RawMessage(`{"provenance":"` + long + `"}`)},
		},
		{
			name:        "composite over the budget dropped, not cut",
			extra:       map[string]any{keyTags: []string{strings.Repeat("y", componentBudgetBytes)}, keyMode: valueFast},
			want:        map[string]any{keyMode: valueFast},
			wantDropped: []string{"metadata.extra.tags"},
		},
		{
			name:        "unencodable value dropped",
			extra:       map[string]any{"fn": func() {}, keyMode: valueFast},
			want:        map[string]any{keyMode: valueFast},
			wantDropped: []string{"metadata.extra.fn"},
		},
		{
			name: "keys past the first 16 dropped",
			extra: func() map[string]any {
				m := map[string]any{}
				for i := 0; i < 18; i++ {
					m[fmt.Sprintf("k%02d", i)] = i
				}
				return m
			}(),
			want: func() map[string]any {
				m := map[string]any{}
				for i := 0; i < 16; i++ {
					m[fmt.Sprintf("k%02d", i)] = i
				}
				return m
			}(),
			wantDropped: []string{"metadata.extra.k16", "metadata.extra.k17"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t)
			e := mustBuild(userCtx(), t, b, WithExtra(tt.extra))[0]
			for k, v := range tt.want {
				assert.Equal(t, v, e.Metadata.Extra[k], k)
			}
			for k := range tt.extra {
				if _, kept := tt.want[k]; !kept {
					if _, reserved := reservedExtraKeys[k]; reserved {
						assert.NotEqual(t, tt.extra[k], e.Metadata.Extra[k], k)
					} else {
						assert.NotContains(t, e.Metadata.Extra, k)
					}
				}
			}
			assert.Equal(t, "req-1", e.Metadata.Extra[MetadataExtraKeyRequestID])
			for _, f := range tt.wantDropped {
				tr, ok := findTruncation(e, f)
				require.True(t, ok, f)
				assert.True(t, tr.Dropped)
				assert.Empty(t, tr.SHA256, "a dropped value is not digested")
			}
			for _, f := range tt.wantCut {
				tr, ok := findTruncation(e, f)
				require.True(t, ok, f)
				assert.False(t, tr.Dropped)
			}
			render(t, []*AuditEvent{e})
		})
	}

	t.Run("a composite changed after NewEvent does not change the event", func(t *testing.T) {
		t.Parallel()
		b, _ := newTestBuilder(t)
		tags := map[string]string{"a": "1"}
		e := mustBuild(userCtx(), t, b, WithExtra(map[string]any{keyTags: tags}))[0]
		tags["a"] = "edited"
		assert.Equal(t, json.RawMessage(`{"a":"1"}`), e.Metadata.Extra[keyTags])
	})
}

func TestNewEvent_EnvelopeFields(t *testing.T) {
	t.Parallel()

	b, _ := newTestBuilder(t)
	before := time.Now()
	first := mustBuild(userCtx(), t, b)[0]
	second := mustBuild(userCtx(), t, b)[0]
	after := time.Now()

	for _, e := range []*AuditEvent{first, second} {
		assert.Equal(t, SchemaVersion, e.Metadata.Extra[MetadataExtraKeySchemaVersion])
		_, err := uuid.Parse(e.Metadata.AuditID)
		require.NoError(t, err)
		assert.Equal(t, time.UTC, e.LoggedAt.Location())
		assert.False(t, e.LoggedAt.Before(before), "loggedAt is not before the call")
		assert.False(t, e.LoggedAt.After(after), "loggedAt is not after the call")
		assert.Equal(t, testComponent, e.Component)
		assert.Equal(t, testType, e.Type)
		assert.Equal(t, OutcomeSuccess, e.Outcome)
		assert.Equal(t, EventSource{Type: SourceTypeLocal, Value: "example-pod"}, e.Source)
		assert.Equal(t, map[string]string{"type": testTargetType, "id": testTargetID, "name": "Blue widget"}, e.Target)
		assert.NotContains(t, e.Metadata.Extra, MetadataExtraKeyPart)
	}
	assert.NotEqual(t, first.Metadata.AuditID, second.Metadata.AuditID)

	line := decode(t, render(t, []*AuditEvent{first})[0])
	extra := line["metadata"].(map[string]any)["extra"].(map[string]any)
	assert.Equal(t, float64(1), extra["schema_version"])
	assert.Equal(t, "1", string(mustJSON(t, extra["schema_version"])), "schema_version is an integer")
	assert.True(t, strings.HasSuffix(line["logged_at"].(string), "Z"), "loggedAt is UTC")
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestNewEvent_RequestIDFromContext(t *testing.T) {
	t.Parallel()

	actorCtx := ContextWithActor(context.Background(), NewUserActor(testUserID, testIssuer))
	tests := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{name: "with request id", ctx: ContextWithRequestID(actorCtx, "req-42"), want: "req-42"},
		{name: "without request id", ctx: actorCtx},
		{name: "empty request id", ctx: ContextWithRequestID(actorCtx, "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t)
			e := mustBuild(tt.ctx, t, b)[0]
			line := decode(t, render(t, []*AuditEvent{e})[0])
			extra := line["metadata"].(map[string]any)["extra"].(map[string]any)
			if tt.want == "" {
				assert.NotContains(t, extra, "request_id")
				return
			}
			assert.Equal(t, tt.want, extra["request_id"])
		})
	}
}

func TestNewEvent_OptionalInputs(t *testing.T) {
	t.Parallel()

	b, _ := newTestBuilder(t)
	chain := &DelegationChain{Chain: []DelegatedActor{{Issuer: testIssuer, Subject: "agent"}}}
	source := EventSource{Type: SourceTypeNetwork, Value: testSourceIP}
	events := mustBuild(userCtx(), t, b,
		WithCause("cause-id"),
		WithDelegation(chain),
		WithPayload(json.RawMessage(`{"a":1}`)),
		WithSource(source),
		WithExtra(map[string]any{"a": 1}),
		WithExtra(map[string]any{"b": 2}),
		WithChanges(FieldChange("color", "blue", "red")),
		WithChanges(SecretFieldChange("api_key")),
	)
	require.Len(t, events, 1)
	e := events[0]
	assert.Equal(t, "cause-id", e.Metadata.Extra[MetadataExtraKeyCause])
	assert.Equal(t, chain.Chain, e.DelegationChain.Chain)
	assert.JSONEq(t, `{"a":1}`, string(*e.Data))
	assert.Equal(t, source, e.Source)
	assert.Equal(t, 1, e.Metadata.Extra["a"])
	assert.Equal(t, 2, e.Metadata.Extra["b"])
	assert.Len(t, e.Metadata.Extra[MetadataExtraKeyChanges], 2)
	assert.NotContains(t, e.Metadata.Extra, MetadataExtraKeyTruncated)
}

func TestNewEventBuilder_Defaults(t *testing.T) {
	t.Parallel()

	b := NewEventBuilder(testComponent, WithBuilderMeterProvider(nil))
	assert.Equal(t, SourceTypeLocal, b.source.Type)
	assert.NotNil(t, b.errors)
	_, err := b.NewEvent(context.Background(), testType, testTarget, OutcomeSuccess)
	require.ErrorIs(t, err, ErrNoActor)
}

func TestIsValidOutcome(t *testing.T) {
	t.Parallel()

	tests := []struct {
		outcome string
		want    bool
	}{
		{OutcomeSuccess, true}, {OutcomeFailure, true}, {OutcomeError, true}, {OutcomeDenied, true},
		{"unknown", false}, {"", false},
	}
	for _, tt := range tests {
		t.Run(tt.outcome, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsValidOutcome(tt.outcome))
		})
	}
}

func TestNewEvent_PerSourceBudgets(t *testing.T) {
	t.Parallel()

	// Each key costs its encoded key and value: 3 + 250 = 253 bytes. Keys are
	// taken in sorted order; once a key would pass the budget it is dropped,
	// but a later, smaller key that still fits is kept.
	value := strings.Repeat("v", 250)
	input := map[string]string{"z": "x"}
	for i := 0; i < 10; i++ {
		input[fmt.Sprintf("k%02d", i)] = value
	}
	anyInput := make(map[string]any, len(input))
	for k, v := range input {
		anyInput[k] = v
	}
	keys := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%sk%02d", prefix, i)
		}
		return out
	}

	tests := []struct {
		name        string
		builderOpts []BuilderOption
		eventOpts   []EventOption
		kept        func(e *AuditEvent) map[string]string
		prefix      string
		wantKept    int // keys k00.. kept, by the budget
	}{
		{
			name: "enricher, 2 KiB",
			builderOpts: []BuilderOption{WithSubjectEnricher(func(context.Context) map[string]string {
				return input
			})},
			kept: func(e *AuditEvent) map[string]string {
				out := map[string]string{}
				for k, v := range e.Subjects {
					if _, actorKey := contractSubjectKeys[k]; !actorKey {
						out[k] = v
					}
				}
				return out
			},
			prefix:   "subjects.",
			wantKept: 8, // 8 * 253 = 2024
		},
		{
			name:      "source extra, 512 bytes",
			eventOpts: []EventOption{WithSource(EventSource{Type: SourceTypeNetwork, Value: testSourceIP, Extra: anyInput})},
			kept: func(e *AuditEvent) map[string]string {
				out := map[string]string{}
				for k, v := range e.Source.Extra {
					out[k] = v.(string)
				}
				return out
			},
			prefix:   "source.extra.",
			wantKept: 2, // 2 * 253 = 506
		},
		{
			name:      "component extra, 2 KiB",
			eventOpts: []EventOption{WithExtra(anyInput)},
			kept: func(e *AuditEvent) map[string]string {
				out := map[string]string{}
				for k, v := range e.Metadata.Extra {
					if _, builderKey := reservedExtraKeys[k]; !builderKey {
						out[k] = v.(string)
					}
				}
				return out
			},
			prefix:   "metadata.extra.",
			wantKept: 8,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t, tt.builderOpts...)
			e := mustBuild(userCtx(), t, b, tt.eventOpts...)[0]

			want := map[string]string{"z": "x"}
			for _, k := range keys("", tt.wantKept) {
				want[k] = value
			}
			assert.Equal(t, want, tt.kept(e))

			var dropped []string
			for _, tr := range truncations(e) {
				if tr.Dropped && strings.HasPrefix(tr.Field, strings.TrimSuffix(tt.prefix, ".")) {
					dropped = append(dropped, tr.Field)
				}
			}
			wantDropped := keys(tt.prefix, 10)[tt.wantKept:]
			if len(wantDropped) > maxDropRecords {
				// Past the first records, one summary stands for the rest.
				wantDropped = append(wantDropped[:maxDropRecords:maxDropRecords], strings.TrimSuffix(tt.prefix, "."))
			}
			assert.ElementsMatch(t, wantDropped, dropped)
		})
	}
}

func TestNewEvent_BudgetDropSummary(t *testing.T) {
	t.Parallel()

	// Fourteen keys of 253 bytes each, within the 16-key cap: the 2 KiB
	// component budget keeps eight, and drops six by budget alone. The
	// first four are recorded individually and one summary stands for the
	// other two.
	extra := make(map[string]any, 14)
	for i := 0; i < 14; i++ {
		extra[fmt.Sprintf("k%02d", i)] = strings.Repeat("v", 250)
	}
	b, _ := newTestBuilder(t)
	e := mustBuild(userCtx(), t, b, WithExtra(extra))[0]

	var individual []string
	var summary *truncation
	for _, tr := range truncations(e) {
		switch {
		case tr.Field == "metadata.extra":
			summary = &tr
		case strings.HasPrefix(tr.Field, "metadata.extra.") && tr.Dropped:
			individual = append(individual, tr.Field)
		}
	}
	assert.ElementsMatch(t, []string{"metadata.extra.k08", "metadata.extra.k09", "metadata.extra.k10",
		"metadata.extra.k11"}, individual)
	require.NotNil(t, summary)
	assert.True(t, summary.Dropped)
	assert.Equal(t, 2, summary.Count)
	assert.Equal(t, len("k12\nk13"), summary.Length)
	assert.Equal(t, digest("k12\nk13"), summary.SHA256)
}

func TestWithExtraOutcomes_PanicsOnInvalidToken(t *testing.T) {
	t.Parallel()

	for _, outcome := range []string{"Unknown", "not a token", "", strings.Repeat("a", MaxReasonBytes+1)} {
		assert.Panics(t, func() { NewEventBuilder(testComponent, WithExtraOutcomes(outcomeUnknown, outcome)) },
			"outcome %q", outcome)
	}
	assert.NotPanics(t, func() { NewEventBuilder(testComponent, WithExtraOutcomes(outcomeUnknown)) })
}

func TestNewEvent_ExtraOutcomes(t *testing.T) {
	t.Parallel()

	b, counts := newTestBuilder(t, WithExtraOutcomes(outcomeUnknown))
	tests := []struct {
		name    string
		ctx     context.Context
		outcome string
		opts    []EventOption
		wantErr error
	}{
		{name: "declared extra outcome", ctx: userCtx(), outcome: outcomeUnknown},
		{name: "closed set still accepted", ctx: userCtx(), outcome: OutcomeFailure},
		{name: "undeclared outcome", ctx: userCtx(), outcome: "conflict", wantErr: ErrInvalidOutcome},
		{name: "anonymous still denied or error",
			ctx: ContextWithActor(context.Background(), NewAnonymousActor()), outcome: outcomeUnknown,
			wantErr: ErrAnonymousInvalidOutcome},
		{name: "anonymous on an open endpoint still not an extra outcome",
			ctx: ContextWithActor(context.Background(), NewAnonymousActor()), outcome: outcomeUnknown,
			opts: []EventOption{WithOpenEndpoint()}, wantErr: ErrAnonymousInvalidOutcome},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			events, err := b.NewEvent(tt.ctx, testType, testTarget, tt.outcome, tt.opts...)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, events)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.outcome, events[0].Outcome)
		})
	}
	t.Cleanup(func() {
		assert.Equal(t, int64(1), counts()[eventErrorInvalidOutcome])
	})

	_, err := NewEventBuilder(testComponent).NewEvent(userCtx(), testType, testTarget, outcomeUnknown)
	require.ErrorIs(t, err, ErrInvalidOutcome, "another builder does not accept it")
}

func TestNewEvent_WithActor(t *testing.T) {
	t.Parallel()

	b, counts := newTestBuilder(t)
	explicit := NewServiceAccountActor(testServiceAccount)

	t.Run("used without an actor in the context", func(t *testing.T) {
		t.Parallel()
		e := mustBuild(context.Background(), t, b, WithActor(explicit))[0]
		assert.Equal(t, testServiceAccount, e.Subjects[SubjectKeyUserID])
	})
	t.Run("wins over the context's actor", func(t *testing.T) {
		t.Parallel()
		e := mustBuild(userCtx(), t, b, WithActor(explicit))[0]
		assert.Equal(t, testServiceAccount, e.Subjects[SubjectKeyUserID])
		assert.Equal(t, "req-1", e.Metadata.Extra[MetadataExtraKeyRequestID], "the request id still comes from the context")
	})
	t.Run("invalid actor refused", func(t *testing.T) {
		t.Parallel()
		_, err := b.NewEvent(userCtx(), testType, testTarget, OutcomeSuccess, WithActor(NewUserActor("", testIssuer)))
		require.ErrorIs(t, err, ErrNoActor)
	})
	t.Cleanup(func() { assert.Equal(t, int64(1), counts()[eventErrorNoActor]) })
}

func TestNewEvent_AuditIDAndOccurredAt(t *testing.T) {
	t.Parallel()

	b, _ := newTestBuilder(t)
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("", 3600))

	e := mustBuild(userCtx(), t, b, WithAuditID("rec-42"), WithOccurredAt(at))[0]
	assert.Equal(t, "rec-42", e.Metadata.AuditID)
	assert.Equal(t, at.UTC(), e.LoggedAt)
	assert.Equal(t, time.UTC, e.LoggedAt.Location())

	before := time.Now().UTC()
	e = mustBuild(userCtx(), t, b, WithAuditID(""), WithOccurredAt(time.Time{}))[0]
	require.NoError(t, uuid.Validate(e.Metadata.AuditID), "an empty id is ignored")
	assert.False(t, e.LoggedAt.Before(before), "a zero time is ignored")

	events := mustBuild(userCtx(), t, b, WithAuditID("rec-43"),
		WithChanges(MembersChange("members", ids("m", 1000, 36), nil)))
	require.Greater(t, len(events), 1)
	assert.Equal(t, "rec-43", events[0].Metadata.AuditID)
	for _, c := range events[1:] {
		assert.NotEqual(t, "rec-43", c.Metadata.AuditID, "continuations get their own ids")
		assert.Equal(t, "rec-43", c.Metadata.Extra[MetadataExtraKeyCause])
	}
}

func TestNewEvent_WithoutSplit(t *testing.T) {
	t.Parallel()

	b, counts := newTestBuilder(t)
	tests := []struct {
		name    string
		opts    []EventOption
		wantErr bool
	}{
		{name: "small event", opts: []EventOption{WithChanges(FieldChange("a", "1", "2"))}},
		{name: "long value cut to fit",
			opts: []EventOption{WithChanges(FieldChange("d", "x", strings.Repeat("v", 50000)))}},
		{name: "values under 4 KiB cut further to fit",
			opts: []EventOption{WithChanges(
				FieldChange("a", strings.Repeat("a", 4000), strings.Repeat("b", 4000)),
				FieldChange("b", strings.Repeat("c", 4000), strings.Repeat("d", 4000)),
				FieldChange("c", strings.Repeat("e", 4000), strings.Repeat("f", 4000)),
				FieldChange("d", strings.Repeat("g", 4000), strings.Repeat("h", 4000)))}},
		{name: "large payload cut to fit",
			opts: []EventOption{WithPayload(json.RawMessage(`"` + strings.Repeat("p", 50000) + `"`))}},
		{name: "list too long for one line",
			opts:    []EventOption{WithChanges(MembersChange("members", ids("m", 1000, 36), nil))},
			wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			events, err := b.NewEvent(userCtx(), testType, testTarget, OutcomeSuccess,
				append(tt.opts, WithoutSplit())...)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrTooLarge)
				assert.Nil(t, events)
				return
			}
			require.NoError(t, err)
			require.Len(t, events, 1)
			assert.NotContains(t, events[0].Metadata.Extra, MetadataExtraKeyParts)
			assert.LessOrEqual(t, len(render(t, events)[0]), MaxLineBytes)
		})
	}
	t.Cleanup(func() { assert.Equal(t, int64(1), counts()[eventErrorTooLarge]) })
}

func TestLogEvents_LogsEverySplitEvent(t *testing.T) {
	t.Parallel()

	b, _ := newTestBuilder(t)
	events := mustBuild(userCtx(), t, b, WithChanges(MembersChange("members", ids("m", 1000, 36), nil)))
	require.Greater(t, len(events), 1)

	var buf bytes.Buffer
	logger := slog.New(HandlerMiddleware(WithWriter(&buf))(slog.NewTextHandler(io.Discard, nil)))
	LogEvents(context.Background(), logger, events)
	lines := bytes.Split(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), []byte("\n"))
	require.Len(t, lines, len(events))
	for i, line := range lines {
		assert.Equal(t, events[i].Metadata.AuditID, decode(t, line)["audit_id"], "event %d in order", i)
	}
}

func TestNewEvent_TargetExtra(t *testing.T) {
	t.Parallel()

	b, _ := newTestBuilder(t)
	long := strings.Repeat("e", 400)
	target := Target{Type: testTargetType, ID: testTargetID, Name: "n", Extra: map[string]string{
		"endpoint": "/v1/widgets", "method": "POST", "server": long,
		TargetKeyType: valueSpoofed, TargetKeyID: valueSpoofed, TargetKeyName: valueSpoofed,
	}}
	events, err := b.NewEvent(userCtx(), testType, target, OutcomeSuccess,
		WithChanges(MembersChange("members", ids("m", 1000, 36), nil)))
	require.NoError(t, err)
	require.Greater(t, len(events), 1)
	for i, e := range events {
		assert.Equal(t, "/v1/widgets", e.Target["endpoint"], "event %d repeats the target extra", i)
		assert.Equal(t, "POST", e.Target["method"])
		assert.Len(t, e.Target["server"], MaxActorStringBytes)
		assert.Equal(t, testTargetType, e.Target[TargetKeyType], "a target extra key cannot replace type")
		assert.Equal(t, testTargetID, e.Target[TargetKeyID])
		_, ok := findTruncation(e, "target.server")
		assert.True(t, ok)
	}
	assert.Equal(t, "n", events[0].Target[TargetKeyName])

	t.Run("bounded by the budget", func(t *testing.T) {
		t.Parallel()
		extra := make(map[string]string, 10)
		for i := 0; i < 10; i++ {
			extra[fmt.Sprintf("k%d", i)] = strings.Repeat("v", 200)
		}
		events, err := b.NewEvent(userCtx(), testType, Target{Type: testTargetType, ID: testTargetID, Extra: extra},
			OutcomeSuccess)
		require.NoError(t, err)
		e := events[0]
		// Each key takes about 204 bytes against a 512-byte budget.
		assert.Len(t, e.Target, 2+2)
		var dropped int
		for _, tr := range truncations(e) {
			if strings.HasPrefix(tr.Field, "target") && tr.Dropped {
				dropped++
			}
		}
		assert.Equal(t, maxDropRecords+1, dropped, "four individual drops and one summary")
	})
}

func TestNewEvent_OpenEndpointMark(t *testing.T) {
	t.Parallel()

	anonCtx := ContextWithRequestID(ContextWithActor(context.Background(), NewAnonymousActor()), "req-1")
	members := MembersChange("members", ids("add", 3000, 36), nil)
	tests := []struct {
		name      string
		ctx       context.Context
		outcome   string
		opts      []EventOption
		wantMark  bool
		wantSplit bool
	}{
		{name: "anonymous success on an open endpoint", ctx: anonCtx, outcome: OutcomeSuccess,
			opts: []EventOption{WithOpenEndpoint()}, wantMark: true},
		{name: "every event of a split set carries the mark", ctx: anonCtx, outcome: OutcomeSuccess,
			opts: []EventOption{WithOpenEndpoint(), WithChanges(members)}, wantMark: true, wantSplit: true},
		{name: "a verified actor on an open endpoint", ctx: userCtx(), outcome: OutcomeSuccess,
			opts: []EventOption{WithOpenEndpoint()}, wantMark: true},
		{name: "no mark without the option", ctx: userCtx(), outcome: OutcomeSuccess},
		{name: "a component key cannot forge the mark", ctx: anonCtx, outcome: OutcomeDenied,
			opts: []EventOption{WithExtra(map[string]any{MetadataExtraKeyOpenEndpoint: true})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, counts := newTestBuilder(t)
			events, err := b.NewEvent(tt.ctx, testType, testTarget, tt.outcome, tt.opts...)
			require.NoError(t, err)
			assert.Empty(t, counts())
			if tt.wantSplit {
				require.Greater(t, len(events), 1, "the set has continuation events")
			}
			for i, e := range events {
				mark, present := e.Metadata.Extra[MetadataExtraKeyOpenEndpoint]
				assert.Equal(t, tt.wantMark, present, "event %d", i)
				if tt.wantMark {
					assert.Equal(t, true, mark, "event %d", i)
				}
				assert.Equal(t, tt.wantMark, e.openEndpoint, "event %d", i)
			}
			render(t, events)
		})
	}

	t.Run("anonymous success without the mark is refused", func(t *testing.T) {
		t.Parallel()
		b, counts := newTestBuilder(t)
		events, err := b.NewEvent(anonCtx, testType, testTarget, OutcomeSuccess,
			WithExtra(map[string]any{MetadataExtraKeyOpenEndpoint: true}))
		require.ErrorIs(t, err, ErrAnonymousInvalidOutcome)
		assert.Nil(t, events)
		assert.Equal(t, map[string]int64{eventErrorAnonymousInvalidOutcome: 1}, counts())
	})
}
