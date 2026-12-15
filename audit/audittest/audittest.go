// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

/*
Package audittest checks a component's audit output against the rules the
audit package's event builder and audit handler middleware enforce.

A component runs the checker in its unit tests against every event type it
declares. It logs the events through a logger built with
audit.HandlerMiddleware and a buffer as the writer, then checks the buffer:

	var buf bytes.Buffer
	logger := slog.New(audit.HandlerMiddleware(audit.WithWriter(&buf))(slog.Default().Handler()))
	// ... exercise the code that logs audit events through logger ...

	checker := audittest.NewChecker(
		audittest.WithLegacyTypes("widget_update"),
		audittest.WithSecrets("s3cr3t-api-key"),
	)
	checker.AssertConforms(t, buf.Bytes())

Each failed rule is reported as a [Violation] that names the check, so a
failure points at the rule that was broken. The checks are:

  - [CheckJSON]: the line is one JSON object.
  - [CheckMessage], [CheckLevel], [CheckLogger]: the message is
    "audit_event", the level is "AUDIT", and logger=audit is present.
  - [CheckEnvelopeKeys]: the line has no top-level key outside the audit
    envelope, such as a trace id stamped by another handler.
  - [CheckType]: the type is three dot-separated lower snake case segments,
    <area>.<resource>.<verb>, or is one of the component's shipped legacy
    types.
  - [CheckOutcome], [CheckReason]: the outcome is in the closed set or one
    declared with [WithExtraOutcomes], and the reason, when present, is a
    bounded lower snake case token.
  - [CheckSchemaVersion]: metadata.extra.schema_version is the integer
    [audit.SchemaVersion].
  - [CheckSize], [CheckActorLength]: the line, newline included, is at most
    [audit.MaxLineBytes], and every subjects value is a string that takes
    at most [audit.MaxActorStringBytes] once JSON-encoded.
  - [CheckRequestID]: a request-scoped event has metadata.extra.request_id.
    An event whose actor is a system actor, and a refusal summary (a denied
    event whose metadata.extra.suppressed is a positive whole count), are
    not request scoped.
  - [CheckPrincipalKind], [CheckUserID], [CheckAnonymousOutcome]: subjects
    has a known principal_kind; it has a string user_id for every kind
    except anonymous, and an anonymous event has no user_id of any type; an
    anonymous event's outcome is denied or error, or success when
    metadata.extra.open_endpoint is true (an event built with
    audit.WithOpenEndpoint).
  - [CheckSecret]: no value the test marks as secret appears anywhere in the
    line.

A component that does not yet follow every rule, such as one whose events
predate the audit package's event builder, can turn checks off with
[WithSkippedChecks] while it closes the gaps.

# Stability

This package is Alpha stability. The API may change without notice.
*/
package audittest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/stacklok/toolhive-core/audit"
)

// Names of the checks, as reported in [Violation.Check].
const (
	CheckJSON             = "json"
	CheckMessage          = "message"
	CheckLevel            = "level"
	CheckLogger           = "logger"
	CheckEnvelopeKeys     = "envelope_keys"
	CheckType             = "type"
	CheckOutcome          = "outcome"
	CheckReason           = "reason"
	CheckSchemaVersion    = "schema_version"
	CheckSize             = "size"
	CheckActorLength      = "actor_length"
	CheckRequestID        = "request_id"
	CheckPrincipalKind    = "principal_kind"
	CheckUserID           = "user_id"
	CheckAnonymousOutcome = "anonymous_outcome"
	CheckSecret           = "secret"
)

// envelopeKeys are the top-level keys an audit line may carry.
var envelopeKeys = map[string]struct{}{
	"time": {}, "level": {}, "msg": {}, "logger": {},
	"audit_id": {}, "type": {}, "logged_at": {}, "outcome": {}, "component": {},
	"source": {}, "subjects": {}, "target": {}, "metadata": {}, "data": {}, "delegation": {},
}

var typePattern = regexp.MustCompile(
	`^[a-z][a-z0-9]*(_[a-z0-9]+)*\.[a-z][a-z0-9]*(_[a-z0-9]+)*\.[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// Violation is one broken rule on one audit line.
type Violation struct {
	// Check is the name of the broken check, one of the Check constants.
	Check string
	// Detail says how the line broke it.
	Detail string
}

// Error implements error.
func (v Violation) Error() string {
	return fmt.Sprintf("audit conformance check %q failed: %s", v.Check, v.Detail)
}

// Option configures a [Checker].
type Option func(*Checker)

// WithLegacyTypes lists event types the component shipped before the
// <area>.<resource>.<verb> naming rule. A shipped type is never renamed,
// because SIEM rules match on it, so these pass the type check.
func WithLegacyTypes(types ...string) Option {
	return func(c *Checker) {
		for _, t := range types {
			c.legacy[t] = struct{}{}
		}
	}
}

// WithSecrets lists secret values, such as a token or key the test used,
// that must not appear anywhere in an audit line. Empty values are ignored.
// No violation's detail prints a secret: a value that holds one is shown as
// "[redacted]". A [CheckSecret] violation names a secret by its number,
// counting from 1 over the non-empty values in the order given, across
// every WithSecrets option.
func WithSecrets(values ...string) Option {
	return func(c *Checker) {
		for _, v := range values {
			if v != "" {
				c.secrets = append(c.secrets, v)
			}
		}
	}
}

// WithExtraOutcomes lists outcomes the component declared to its event
// builder with audit.WithExtraOutcomes, which pass the outcome check.
func WithExtraOutcomes(outcomes ...string) Option {
	return func(c *Checker) {
		for _, o := range outcomes {
			c.outcomes[o] = struct{}{}
		}
	}
}

// WithSkippedChecks turns off the named checks, given as Check constants,
// for a component whose output does not yet follow every rule, such as one
// that does not build its events with the audit package's event builder.
// Each skipped check is a gap to close; skip as few as the component needs.
func WithSkippedChecks(checks ...string) Option {
	return func(c *Checker) {
		for _, check := range checks {
			c.skipped[check] = struct{}{}
		}
	}
}

// Checker checks audit lines. Create one with [NewChecker].
type Checker struct {
	legacy   map[string]struct{}
	outcomes map[string]struct{}
	skipped  map[string]struct{}
	secrets  []string
}

// NewChecker returns a [Checker].
func NewChecker(opts ...Option) *Checker {
	c := &Checker{
		legacy:   make(map[string]struct{}),
		outcomes: make(map[string]struct{}),
		skipped:  make(map[string]struct{}),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// AssertConforms reports a test error for every violation on every line of
// output, the bytes the audit handler middleware wrote. It also fails when
// output holds no audit line, so a test cannot pass by logging nothing.
func (c *Checker) AssertConforms(tb testing.TB, output []byte) {
	tb.Helper()
	lines := splitLines(output)
	if len(lines) == 0 {
		tb.Error(errNoLines.Error())
		return
	}
	for i, line := range lines {
		for _, v := range c.Violations(line) {
			tb.Errorf("audit line %d: %v", i+1, v)
		}
	}
}

// errNoLines is returned for output that holds no audit line.
var errNoLines = errors.New("audit conformance: no audit lines in output")

// CheckOutput checks every line of output and returns the violations
// joined, or nil when every line conforms. Like [Checker.AssertConforms],
// it fails when output holds no audit line, so a test cannot pass by
// logging nothing.
func (c *Checker) CheckOutput(output []byte) error {
	lines := splitLines(output)
	if len(lines) == 0 {
		return errNoLines
	}
	var errs []error
	for i, line := range lines {
		for _, v := range c.Violations(line) {
			errs = append(errs, fmt.Errorf("audit line %d: %w", i+1, v))
		}
	}
	return errors.Join(errs...)
}

// CheckLine checks one audit line and returns its violations joined, or nil
// when it conforms. The line may or may not end with its newline.
func (c *Checker) CheckLine(line []byte) error {
	var errs []error
	for _, v := range c.Violations(line) {
		errs = append(errs, v)
	}
	return errors.Join(errs...)
}

// Violations returns every rule one audit line breaks. The line may or may
// not end with its newline.
func (c *Checker) Violations(line []byte) []Violation {
	line = bytes.TrimSuffix(line, []byte("\n"))
	var out []Violation
	fail := func(check, format string, args ...any) {
		if _, skip := c.skipped[check]; !skip {
			out = append(out, Violation{Check: check, Detail: c.redact(format, args)})
		}
	}

	if size := len(line) + 1; size > audit.MaxLineBytes {
		fail(CheckSize, "line is %d bytes with its newline, over %d", size, audit.MaxLineBytes)
	}
	c.checkSecrets(line, fail)

	var rec map[string]any
	if err := json.Unmarshal(line, &rec); err != nil {
		fail(CheckJSON, "line is not a JSON object: %v", err)
		return out
	}
	c.checkHeader(rec, fail)
	c.checkEvent(rec, fail)
	return out
}

type failFunc func(check, format string, args ...any)

func (*Checker) checkHeader(rec map[string]any, fail failFunc) {
	if msg, _ := rec["msg"].(string); msg != "audit_event" {
		fail(CheckMessage, "msg is %q, want %q", msg, "audit_event")
	}
	if level, _ := rec["level"].(string); level != "AUDIT" {
		fail(CheckLevel, "level is %q, want %q", level, "AUDIT")
	}
	if logger, _ := rec["logger"].(string); logger != "audit" {
		fail(CheckLogger, "logger is %q, want %q", logger, "audit")
	}
	for k := range rec {
		if _, ok := envelopeKeys[k]; !ok {
			fail(CheckEnvelopeKeys, "top-level key %q is not part of the audit envelope", k)
		}
	}
}

func (c *Checker) checkEvent(rec map[string]any, fail failFunc) {
	eventType, _ := rec["type"].(string)
	if _, legacy := c.legacy[eventType]; !legacy && !typePattern.MatchString(eventType) {
		fail(CheckType, "type %q is not <area>.<resource>.<verb> in lower snake case nor a declared legacy type", eventType)
	}
	outcome, _ := rec["outcome"].(string)
	if _, extra := c.outcomes[outcome]; !extra && !audit.IsValidOutcome(outcome) {
		fail(CheckOutcome, "outcome %q is not success, failure, error, denied or a declared extra outcome", outcome)
	}

	metadata, _ := rec["metadata"].(map[string]any)
	extra, _ := metadata["extra"].(map[string]any)
	if reason, present := extra[audit.MetadataExtraKeyReason]; present {
		if s, _ := reason.(string); !audit.IsValidReason(s) {
			fail(CheckReason, "reason %v is not a lower snake case token of at most %d bytes", reason, audit.MaxReasonBytes)
		}
	}
	if v, _ := extra[audit.MetadataExtraKeySchemaVersion].(float64); v != audit.SchemaVersion {
		fail(CheckSchemaVersion, "metadata.extra.schema_version is %v, want %d",
			extra[audit.MetadataExtraKeySchemaVersion], audit.SchemaVersion)
	}

	subjects, _ := rec["subjects"].(map[string]any)
	openEndpoint, _ := extra[audit.MetadataExtraKeyOpenEndpoint].(bool)
	kind := checkActor(subjects, outcome, openEndpoint, fail)

	requestScoped := kind != audit.PrincipalKindSystem && !isRefusalSummary(extra, outcome)
	if id, _ := extra[audit.MetadataExtraKeyRequestID].(string); requestScoped && id == "" {
		fail(CheckRequestID, "request-scoped event has no metadata.extra.request_id")
	}
}

// isRefusalSummary reports whether an event is a refusal summary: its
// metadata.extra.suppressed is a positive whole count and its outcome is
// denied. Any other suppressed value does not exempt the event.
func isRefusalSummary(extra map[string]any, outcome string) bool {
	n, ok := extra[audit.MetadataExtraKeySuppressed].(float64)
	return ok && n >= 1 && n == math.Trunc(n) && outcome == audit.OutcomeDenied
}

// checkActor checks the actor in subjects and returns its principal kind.
// openEndpoint reports whether the event carries the open endpoint mark,
// which lets an anonymous event have the outcome success.
func checkActor(subjects map[string]any, outcome string, openEndpoint bool, fail failFunc) audit.PrincipalKind {
	for k, v := range subjects {
		s, isString := v.(string)
		if !isString {
			fail(CheckActorLength, "subjects.%s is %s, not a string", k, jsonKind(v))
			continue
		}
		if n := encodedLen(s); n > audit.MaxActorStringBytes {
			fail(CheckActorLength, "subjects.%s is %d bytes JSON-encoded, over %d", k, n, audit.MaxActorStringBytes)
		}
	}
	kindValue, _ := subjects[audit.SubjectKeyPrincipalKind].(string)
	kind := audit.PrincipalKind(kindValue)
	userIDValue, hasUserID := subjects[audit.SubjectKeyUserID]
	userID, _ := userIDValue.(string)
	switch kind {
	case audit.PrincipalKindAnonymous:
		if hasUserID {
			fail(CheckUserID, "anonymous event has user_id")
		}
		switch {
		case outcome == audit.OutcomeDenied, outcome == audit.OutcomeError:
		case outcome == audit.OutcomeSuccess && openEndpoint:
		case outcome == audit.OutcomeSuccess:
			fail(CheckAnonymousOutcome,
				"anonymous event has outcome %q without metadata.extra.%s true, want denied or error",
				outcome, audit.MetadataExtraKeyOpenEndpoint)
		default:
			fail(CheckAnonymousOutcome,
				"anonymous event has outcome %q, want denied or error, or success on an open endpoint", outcome)
		}
	case audit.PrincipalKindUser, audit.PrincipalKindServiceAccount,
		audit.PrincipalKindSCIMIssuer, audit.PrincipalKindSystem:
		if userID == "" {
			fail(CheckUserID, "%s event has no string user_id", kind)
		}
	default:
		fail(CheckPrincipalKind, "subjects.principal_kind is %q, not a known principal kind", kindValue)
	}
	return kind
}

// checkSecrets looks for each secret in the raw line and in every decoded
// string, so JSON escaping cannot hide one.
func (c *Checker) checkSecrets(line []byte, fail failFunc) {
	if len(c.secrets) == 0 {
		return
	}
	var decoded any
	_ = json.Unmarshal(line, &decoded) // an undecodable line is still searched raw
	strs := collectStrings(decoded, nil)
	for i, secret := range c.secrets {
		found := bytes.Contains(line, []byte(secret))
		for _, s := range strs {
			found = found || strings.Contains(s, secret)
		}
		if found {
			// Name the secret by position only, so the failure message does
			// not print it.
			fail(CheckSecret, "secret value #%d appears in the line", i+1)
		}
	}
}

// redact formats a violation's detail with every argument that holds a
// secret replaced, so a failure message never prints one, quoted or not.
// The message's own text is left alone, so a secret that happens to match
// part of it does not garble the detail.
func (c *Checker) redact(format string, args []any) string {
	if len(c.secrets) == 0 {
		return fmt.Sprintf(format, args...)
	}
	safe := make([]any, len(args))
	for i, arg := range args {
		safe[i] = arg
		s := fmt.Sprint(arg)
		for _, secret := range c.secrets {
			if strings.Contains(s, secret) {
				safe[i] = "[redacted]"
				break
			}
		}
	}
	return fmt.Sprintf(format, safe...)
}

// encodedLen returns the bytes s takes inside a JSON string as the audit
// handler middleware writes it, without the quotes. Like slog's JSON
// handler, it does not escape <, > and &.
func encodedLen(s string) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return buf.Len() - len("\"\"\n")
}

// jsonKind names the JSON type of a decoded value.
func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "a boolean"
	case float64:
		return "a number"
	case map[string]any:
		return "an object"
	case []any:
		return "an array"
	default:
		return "a string"
	}
}

func collectStrings(v any, out []string) []string {
	switch tv := v.(type) {
	case string:
		out = append(out, tv)
	case map[string]any:
		for k, e := range tv {
			out = append(out, k)
			out = collectStrings(e, out)
		}
	case []any:
		for _, e := range tv {
			out = collectStrings(e, out)
		}
	}
	return out
}

func splitLines(output []byte) [][]byte {
	var lines [][]byte
	for _, line := range bytes.Split(output, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}
