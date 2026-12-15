// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audittest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
)

// conformingLine builds a conforming event with the builder and returns the
// line the audit handler middleware writes for it.
func conformingLine(t *testing.T) []byte {
	t.Helper()
	ctx := audit.ContextWithActor(context.Background(), audit.NewUserActor("u-1", "https://issuer.example.com"))
	ctx = audit.ContextWithRequestID(ctx, "req-1")
	return logged(ctx, t, "widgets.widget.update", audit.OutcomeSuccess)
}

func logged(ctx context.Context, t *testing.T, eventType, outcome string, opts ...audit.EventOption) []byte {
	t.Helper()
	b := audit.NewEventBuilder("example-service")
	events, err := b.NewEvent(ctx, eventType, audit.Target{Type: "widget", ID: "w-1"}, outcome, opts...)
	require.NoError(t, err)
	var buf bytes.Buffer
	logger := slog.New(audit.HandlerMiddleware(audit.WithWriter(&buf))(slog.NewTextHandler(io.Discard, nil)))
	audit.LogEvents(ctx, logger, events)
	return buf.Bytes()
}

// mutate decodes line, applies fn to the decoded object and re-encodes it.
func mutate(t *testing.T, line []byte, fn func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(line, &m))
	fn(m)
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return append(out, '\n')
}

func extra(m map[string]any) map[string]any {
	return m["metadata"].(map[string]any)["extra"].(map[string]any)
}

func subjects(m map[string]any) map[string]any {
	return m["subjects"].(map[string]any)
}

func checks(err error) []string {
	var out []string
	var walk func(error)
	walk = func(err error) {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			for _, e := range joined.Unwrap() {
				walk(e)
			}
			return
		}
		var v audittest.Violation
		if errors.As(err, &v) {
			out = append(out, v.Check)
		}
	}
	if err != nil {
		walk(err)
	}
	return out
}

func TestConformance_EachRule(t *testing.T) {
	t.Parallel()

	const secret = "s3cr3t-token-value"
	// JSON escapes the quote and Go's encoder the angle bracket, so this
	// secret never appears verbatim in the raw line.
	const escaped = `pa"ss<word`
	base := conformingLine(t)
	checker := audittest.NewChecker(
		audittest.WithLegacyTypes("widget_update"),
		audittest.WithSecrets(secret, escaped, ""),
	)

	tests := []struct {
		name string
		line []byte
		want string // "" means the line conforms
	}{
		{name: "conforming event", line: base},
		{name: "legacy type", line: mutate(t, base, func(m map[string]any) { m["type"] = "widget_update" })},
		{name: "not json", line: []byte("{not json\n"), want: audittest.CheckJSON},
		{name: "message", line: mutate(t, base, func(m map[string]any) { m["msg"] = "widget updated" }),
			want: audittest.CheckMessage},
		{name: "level", line: mutate(t, base, func(m map[string]any) { m["level"] = "INFO+2" }),
			want: audittest.CheckLevel},
		{name: "logger", line: mutate(t, base, func(m map[string]any) { delete(m, "logger") }),
			want: audittest.CheckLogger},
		{name: "type with two segments", line: mutate(t, base, func(m map[string]any) { m["type"] = "widget.update" }),
			want: audittest.CheckType},
		{name: "type not snake case", line: mutate(t, base, func(m map[string]any) { m["type"] = "widgets.Widget.update" }),
			want: audittest.CheckType},
		{name: "outcome", line: mutate(t, base, func(m map[string]any) { m["outcome"] = "unknown" }),
			want: audittest.CheckOutcome},
		{name: "reason", line: mutate(t, base, func(m map[string]any) { extra(m)["reason"] = "Row not found" }),
			want: audittest.CheckReason},
		{name: "schema version", line: mutate(t, base, func(m map[string]any) { extra(m)["schema_version"] = 2 }),
			want: audittest.CheckSchemaVersion},
		{name: "size", line: mutate(t, base, func(m map[string]any) {
			m["target"].(map[string]any)["name"] = strings.Repeat("n", audit.MaxLineBytes)
		}), want: audittest.CheckSize},
		{name: "actor string length", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["user"] = strings.Repeat("a", audit.MaxActorStringBytes+1)
		}), want: audittest.CheckActorLength},
		{name: "request id", line: mutate(t, base, func(m map[string]any) { delete(extra(m), "request_id") }),
			want: audittest.CheckRequestID},
		{name: "request id with a null suppressed count", line: mutate(t, base, func(m map[string]any) {
			delete(extra(m), "request_id")
			extra(m)["suppressed"] = nil
		}), want: audittest.CheckRequestID},
		{name: "request id with a suppressed count on a success", line: mutate(t, base, func(m map[string]any) {
			delete(extra(m), "request_id")
			extra(m)["suppressed"] = 3
		}), want: audittest.CheckRequestID},
		{name: "actor value not a string", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["client_id"] = 42
		}), want: audittest.CheckActorLength},
		{name: "principal kind missing", line: mutate(t, base, func(m map[string]any) {
			delete(subjects(m), "principal_kind")
		}), want: audittest.CheckPrincipalKind},
		{name: "principal kind unknown", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = "robot"
		}), want: audittest.CheckPrincipalKind},
		{name: "user id missing", line: mutate(t, base, func(m map[string]any) { delete(subjects(m), "user_id") }),
			want: audittest.CheckUserID},
		{name: "anonymous with user id", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			m["outcome"] = "denied"
		}), want: audittest.CheckUserID},
		{name: "anonymous outcome", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			delete(subjects(m), "user_id")
		}), want: audittest.CheckAnonymousOutcome},
		{name: "anonymous success on an open endpoint", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			delete(subjects(m), "user_id")
			extra(m)["open_endpoint"] = true
		})},
		{name: "anonymous success with a false open endpoint mark", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			delete(subjects(m), "user_id")
			extra(m)["open_endpoint"] = false
		}), want: audittest.CheckAnonymousOutcome},
		{name: "anonymous success with a string open endpoint mark", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			delete(subjects(m), "user_id")
			extra(m)["open_endpoint"] = "true"
		}), want: audittest.CheckAnonymousOutcome},
		{name: "anonymous failure on an open endpoint", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			delete(subjects(m), "user_id")
			extra(m)["open_endpoint"] = true
			m["outcome"] = audit.OutcomeFailure
		}), want: audittest.CheckAnonymousOutcome},
		{name: "secret in a value", line: mutate(t, base, func(m map[string]any) {
			m["target"].(map[string]any)["name"] = "token=" + secret
		}), want: audittest.CheckSecret},
		{name: "secret hidden by escaping", line: mutate(t, base, func(m map[string]any) {
			extra(m)["note"] = "x " + escaped + " y"
		}), want: audittest.CheckSecret},
	}
	// A secret in a field another check echoes is redacted from that
	// check's message too.
	echoed := []struct {
		name  string
		line  []byte
		check string
	}{
		{name: "secret in the type", line: mutate(t, base, func(m map[string]any) { m["type"] = "Bad " + secret }),
			check: audittest.CheckType},
		{name: "secret in a quoted value", line: mutate(t, base, func(m map[string]any) { m["msg"] = escaped }),
			check: audittest.CheckMessage},
		{name: "secret in a foreign key", line: mutate(t, base, func(m map[string]any) { m[secret] = "x" }),
			check: audittest.CheckEnvelopeKeys},
	}
	t.Run("a secret matching message text leaves the text alone", func(t *testing.T) {
		t.Parallel()
		short := audittest.NewChecker(audittest.WithSecrets("want"))
		line := mutate(t, base, func(m map[string]any) { m["msg"] = "x" })
		require.Equal(t, []audittest.Violation{{Check: audittest.CheckMessage, Detail: `msg is "x", want "audit_event"`}},
			short.Violations(line))
	})
	for _, tt := range echoed {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checker.CheckLine(tt.line)
			require.Error(t, err)
			assert.Contains(t, checks(err), tt.check)
			assert.NotContains(t, err.Error(), secret, "the message does not print the secret")
			assert.NotContains(t, err.Error(), escaped, "the message does not print the secret")
			assert.NotContains(t, err.Error(), `pa\"ss`, "the message does not print the secret quoted")
			assert.Contains(t, err.Error(), "[redacted]")
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checker.CheckLine(tt.line)
			if tt.want == "" {
				require.NoError(t, err)
				assert.Empty(t, checker.Violations(tt.line))
				return
			}
			require.Error(t, err)
			assert.Equal(t, []string{tt.want}, checks(err), "the line breaks only %s", tt.want)
			assert.Contains(t, err.Error(), `"`+tt.want+`"`, "the message names the check")
			if tt.want == audittest.CheckSecret {
				assert.NotContains(t, err.Error(), secret, "the message does not print the secret")
				assert.NotContains(t, err.Error(), escaped, "the message does not print the secret")
			}
		})
	}
}

// sized returns base with its target name padded so the line is exactly n
// bytes before its newline.
func sized(t *testing.T, base []byte, n int) []byte {
	t.Helper()
	empty := mutate(t, base, func(m map[string]any) { m["target"].(map[string]any)["name"] = "" })
	pad := n - (len(empty) - 1)
	require.GreaterOrEqual(t, pad, 0)
	line := mutate(t, base, func(m map[string]any) { m["target"].(map[string]any)["name"] = strings.Repeat("n", pad) })
	require.Len(t, line, n+1)
	return line
}

func TestConformance_LimitsAtTheBoundary(t *testing.T) {
	t.Parallel()

	checker := audittest.NewChecker()
	base := conformingLine(t)
	withUser := func(user string) []byte {
		return mutate(t, base, func(m map[string]any) { subjects(m)["user"] = user })
	}

	tests := []struct {
		name string
		line []byte
		want []string
	}{
		{name: "line of the limit with its newline", line: sized(t, base, audit.MaxLineBytes-1)},
		{name: "line one byte over the limit with its newline", line: sized(t, base, audit.MaxLineBytes),
			want: []string{audittest.CheckSize}},
		{name: "actor string of 256 bytes", line: withUser(strings.Repeat("a", audit.MaxActorStringBytes))},
		{name: "actor string of 128 two-byte runes", line: withUser(strings.Repeat("é", audit.MaxActorStringBytes/2))},
		{name: "actor string of 129 two-byte runes", line: withUser(strings.Repeat("é", audit.MaxActorStringBytes/2+1)),
			want: []string{audittest.CheckActorLength}},
		// A control character takes 6 bytes once encoded (\u0001).
		{name: "actor string of 42 control characters", line: withUser(strings.Repeat("\x01", 42))},
		{name: "actor string of 43 control characters", line: withUser(strings.Repeat("\x01", 43)),
			want: []string{audittest.CheckActorLength}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, checks(checker.CheckLine(tt.line)))
		})
	}
}

func TestConformance_ExtraOutcomesAndSkippedChecks(t *testing.T) {
	t.Parallel()

	base := conformingLine(t)
	unknown := mutate(t, base, func(m map[string]any) { m["outcome"] = "unknown" })
	noVersion := mutate(t, base, func(m map[string]any) { delete(extra(m), "schema_version") })
	tests := []struct {
		name    string
		checker *audittest.Checker
		line    []byte
		want    []string
	}{
		{name: "undeclared outcome", checker: audittest.NewChecker(), line: unknown,
			want: []string{audittest.CheckOutcome}},
		{name: "declared outcome", checker: audittest.NewChecker(audittest.WithExtraOutcomes("unknown")), line: unknown},
		{name: "check not skipped", checker: audittest.NewChecker(), line: noVersion,
			want: []string{audittest.CheckSchemaVersion}},
		{name: "check skipped", checker: audittest.NewChecker(audittest.WithSkippedChecks(audittest.CheckSchemaVersion)),
			line: noVersion},
		{name: "other checks still run",
			checker: audittest.NewChecker(audittest.WithSkippedChecks(audittest.CheckSchemaVersion)),
			line:    mutate(t, noVersion, func(m map[string]any) { m["level"] = "INFO" }),
			want:    []string{audittest.CheckLevel}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, checks(tt.checker.CheckLine(tt.line)))
		})
	}
}

func TestConformance_NonStringUserID(t *testing.T) {
	t.Parallel()

	// A user_id of another type is not a string actor value, and counts as
	// present for an anonymous event and as missing for any other kind.
	checker := audittest.NewChecker()
	base := conformingLine(t)
	tests := []struct {
		name string
		line []byte
	}{
		{name: "anonymous", line: mutate(t, base, func(m map[string]any) {
			subjects(m)["principal_kind"] = string(audit.PrincipalKindAnonymous)
			subjects(m)["user_id"] = 42
			m["outcome"] = "denied"
		})},
		{name: "user", line: mutate(t, base, func(m map[string]any) { subjects(m)["user_id"] = 42 })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, []string{audittest.CheckActorLength, audittest.CheckUserID},
				checks(checker.CheckLine(tt.line)))
		})
	}
}

func TestConformance_RequestIDRequiredForRequestScoped(t *testing.T) {
	t.Parallel()

	checker := audittest.NewChecker()
	userCtx := audit.ContextWithActor(context.Background(), audit.NewUserActor("u-1", "iss"))
	anonCtx := audit.ContextWithActor(context.Background(), audit.NewAnonymousActor())
	systemCtx := audit.ContextWithActor(context.Background(), audit.NewSystemActor("jobs.cleanup"))

	tests := []struct {
		name string
		line []byte
		want []string
	}{
		{name: "user event without request id", line: logged(userCtx, t, "widgets.widget.update", audit.OutcomeSuccess),
			want: []string{audittest.CheckRequestID}},
		{name: "anonymous event without request id",
			line: logged(anonCtx, t, "auth.token.verify", audit.OutcomeDenied),
			want: []string{audittest.CheckRequestID}},
		{name: "user event with request id",
			line: logged(audit.ContextWithRequestID(userCtx, "req-1"), t, "widgets.widget.update", audit.OutcomeSuccess)},
		{name: "system event without request id", line: logged(systemCtx, t, "jobs.cleanup.run", audit.OutcomeSuccess)},
		{name: "refusal summary without request id",
			line: mutate(t, logged(anonCtx, t, "auth.token.verify", audit.OutcomeDenied), func(m map[string]any) {
				extra(m)["suppressed"] = 41
			})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, checks(checker.CheckLine(tt.line)))
		})
	}
}

func TestConformance_RejectsForeignKeys(t *testing.T) {
	t.Parallel()

	checker := audittest.NewChecker()
	base := conformingLine(t)
	tests := []struct {
		name string
		key  string
	}{
		{name: "trace id from another handler", key: "trace_id"},
		{name: "logger context attribute", key: "service"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			line := mutate(t, base, func(m map[string]any) { m[tt.key] = "x" })
			err := checker.CheckLine(line)
			require.Error(t, err)
			assert.Equal(t, []string{audittest.CheckEnvelopeKeys}, checks(err))
			assert.Contains(t, err.Error(), tt.key)
		})
	}
}

func TestConformance_BuilderOutputConforms(t *testing.T) {
	t.Parallel()

	added := make([]string, 3000)
	for i := range added {
		added[i] = strings.Repeat("m", 30) + string(rune('a'+i%26))
	}
	hops := make([]audit.DelegatedActor, 200)
	for i := range hops {
		hops[i] = audit.DelegatedActor{Issuer: "https://issuer.example.com", Subject: fmt.Sprintf("agent-%03d", i)}
	}
	// JSON escapes control characters and renders invalid UTF-8 as U+FFFD,
	// so these actor strings grow on the line; the builder must still keep
	// them within the actor length check and every line within the limit.
	escaped := strings.Repeat("\x01", 400)
	invalid := strings.Repeat("\xff", 400)
	everyField := func(s string) audit.Actor {
		return audit.NewUserActor(s, s, audit.WithActorDisplayName(s), audit.WithActorClientID(s),
			audit.WithActorClientInfo(s, s), audit.WithActorTokenFingerprint(s))
	}

	tests := []struct {
		name    string
		actor   audit.Actor
		outcome string
		opts    []audit.EventOption
	}{
		{name: "user", actor: audit.NewUserActor("u-1", "https://issuer.example.com"), outcome: audit.OutcomeSuccess},
		{name: "service account", actor: audit.NewServiceAccountActor("sa-1"), outcome: audit.OutcomeFailure},
		{name: "scim issuer", actor: audit.NewSCIMIssuerActor("scim-1", "fp",
			audit.WithActorDisplayName(strings.Repeat("d", 400))), outcome: audit.OutcomeSuccess},
		{name: "system", actor: audit.NewSystemActor("jobs.cleanup"), outcome: audit.OutcomeSuccess},
		{name: "anonymous denied", actor: audit.NewAnonymousActor(), outcome: audit.OutcomeDenied},
		{name: "anonymous error", actor: audit.NewAnonymousActor(), outcome: audit.OutcomeError},
		{name: "anonymous success on an open endpoint", actor: audit.NewAnonymousActor(),
			outcome: audit.OutcomeSuccess, opts: []audit.EventOption{audit.WithOpenEndpoint()}},
		{name: "control characters in every actor field", actor: everyField(escaped), outcome: audit.OutcomeSuccess},
		{name: "invalid utf-8 in every actor field", actor: everyField(invalid), outcome: audit.OutcomeSuccess},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := audit.ContextWithRequestID(audit.ContextWithActor(context.Background(), tt.actor), "req-1")
			out := logged(ctx, t, "provisioning.user.update", tt.outcome, append([]audit.EventOption{
				audit.WithChanges(audit.SecretFieldChange("token"), audit.MembersChange("groups", added, nil)),
				audit.WithDelegation(&audit.DelegationChain{Chain: hops}),
				audit.WithPayload(json.RawMessage(`"` + strings.Repeat("p", 20000) + `"`)),
			}, tt.opts...)...)
			require.Greater(t, bytes.Count(out, []byte("\n")), 1, "the output has continuation events")
			assert.Contains(t, string(out), `"delegation"`)

			checker := audittest.NewChecker()
			require.NoError(t, checker.CheckOutput(out))
			checker.AssertConforms(t, out)
		})
	}
}

func TestConformance_OutputErrors(t *testing.T) {
	t.Parallel()

	checker := audittest.NewChecker()
	good := conformingLine(t)
	bad := mutate(t, good, func(m map[string]any) { m["outcome"] = "maybe" })

	err := checker.CheckOutput(append(append([]byte{}, good...), bad...))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audit line 2")
	assert.Equal(t, []string{audittest.CheckOutcome}, checks(err))

	rec := &recorder{}
	checker.AssertConforms(rec, bad)
	assert.Len(t, rec.errors, 1)
	assert.Contains(t, rec.errors[0], audittest.CheckOutcome)

	rec = &recorder{}
	checker.AssertConforms(rec, nil)
	assert.Equal(t, []string{"audit conformance: no audit lines in output"}, rec.errors)

	err = checker.CheckOutput([]byte("\n"))
	require.Error(t, err, "output with no audit line fails, as with AssertConforms")
	assert.Equal(t, "audit conformance: no audit lines in output", err.Error())
}

// recorder captures the errors AssertConforms reports.
type recorder struct {
	testing.TB
	errors []string
}

func (*recorder) Helper() {}

func (r *recorder) Error(args ...any) {
	r.errors = append(r.errors, strings.TrimSpace(fmt.Sprint(args...)))
}

func (r *recorder) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

// TestConformance_AnonymousOpenEndpoint checks the open endpoint mark end to
// end: an anonymous success the builder marks passes, an anonymous success
// with the mark removed fails, and anonymous denied and error events pass
// with or without the mark.
func TestConformance_AnonymousOpenEndpoint(t *testing.T) {
	t.Parallel()

	ctx := audit.ContextWithActor(context.Background(), audit.NewAnonymousActor(
		audit.WithActorClientInfo("example-client", "1.0")))
	ctx = audit.ContextWithRequestID(ctx, "req-1")
	const registerType = "auth.client.register"
	checker := audittest.NewChecker()

	tests := []struct {
		name    string
		outcome string
		open    bool
		// unmark removes the mark from the logged line.
		unmark  bool
		wantErr bool
	}{
		{name: "marked success", outcome: audit.OutcomeSuccess, open: true},
		{name: "marked success with the mark removed", outcome: audit.OutcomeSuccess, open: true, unmark: true,
			wantErr: true},
		{name: "unmarked denied", outcome: audit.OutcomeDenied},
		{name: "marked denied", outcome: audit.OutcomeDenied, open: true},
		{name: "unmarked error", outcome: audit.OutcomeError},
		{name: "marked error", outcome: audit.OutcomeError, open: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var opts []audit.EventOption
			if tt.open {
				opts = append(opts, audit.WithOpenEndpoint())
			}
			out := logged(ctx, t, registerType, tt.outcome, opts...)
			if tt.unmark {
				out = mutate(t, out, func(m map[string]any) { delete(extra(m), audit.MetadataExtraKeyOpenEndpoint) })
			}
			err := checker.CheckOutput(out)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			assert.Equal(t, []string{audittest.CheckAnonymousOutcome}, checks(err))
		})
	}
}
