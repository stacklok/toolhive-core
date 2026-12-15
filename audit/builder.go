// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// SchemaVersion is the value of metadata.extra.schema_version on every event
// the [EventBuilder] builds. It increases only on a breaking change to the
// keys the builder writes.
const SchemaVersion = 1

// TargetKeyID is the key for the target's stable id in the target map.
const TargetKeyID = "id"

// Keys the [EventBuilder] writes to metadata.extra. A component key passed
// with [WithExtra] that uses one of these names is dropped.
const (
	// MetadataExtraKeySchemaVersion holds [SchemaVersion].
	MetadataExtraKeySchemaVersion = "schema_version"
	// MetadataExtraKeyReason holds the bounded reason token set with [WithReason].
	MetadataExtraKeyReason = "reason"
	// MetadataExtraKeyRequestID holds the request id from [ContextWithRequestID].
	MetadataExtraKeyRequestID = "request_id"
	// MetadataExtraKeyCause holds the audit id of the event that caused this
	// one: the caller's [WithCause] on a first event, or the first event's
	// audit id on a continuation event.
	MetadataExtraKeyCause = "cause"
	// MetadataExtraKeyChanges holds the [Change] list set with [WithChanges].
	// Read it from the event's JSON form; a [Change] has no accessors.
	MetadataExtraKeyChanges = "changes"
	// MetadataExtraKeyTruncated lists each value the builder cut or dropped,
	// with its field name and original length, and, for a cut value, the
	// SHA-256 digest of the full value. The value is of an unexported type;
	// read it from the event's JSON form, where each record is an object with
	// the keys field and length, and, when set, sha256, dropped and count.
	MetadataExtraKeyTruncated = "truncated"
	// MetadataExtraKeyPart is the 1-based position of an event among the
	// events one [EventBuilder.NewEvent] call returned, when it returned more
	// than one.
	MetadataExtraKeyPart = "part"
	// MetadataExtraKeyParts is the number of events one
	// [EventBuilder.NewEvent] call returned, when it returned more than one.
	MetadataExtraKeyParts = "parts"
	// MetadataExtraKeyHopOffset is the index, in the caller's delegation
	// chain, of the first hop an event carries, on each event that carries
	// hops when a call returned more than one event. A continuation's chain
	// starts part way along the caller's chain, so its chain[0] is the
	// current actor only when this is 0.
	MetadataExtraKeyHopOffset = "hop_offset"
	// MetadataExtraKeySuppressed holds the number of refusals a refusal
	// summary event stands for. The builder never sets it; it is reserved so
	// a component key cannot claim it.
	MetadataExtraKeySuppressed = "suppressed"
	// MetadataExtraKeySuppressedByType holds, on an anonymous refusal
	// overflow summary, the number of suppressed refusals per event type.
	// The builder never sets it; it is reserved so a component key cannot
	// claim it.
	MetadataExtraKeySuppressedByType = "suppressed_by_type"
	// MetadataExtraKeyOpenEndpoint is true on every event built with
	// [WithOpenEndpoint]: the action ran on an endpoint that is
	// unauthenticated by design. It is the mark that lets an anonymous event
	// have the outcome [OutcomeSuccess].
	MetadataExtraKeyOpenEndpoint = "open_endpoint"
)

// reservedExtraKeys are the metadata.extra keys a component cannot set.
var reservedExtraKeys = map[string]struct{}{
	MetadataExtraKeySchemaVersion:    {},
	MetadataExtraKeyReason:           {},
	MetadataExtraKeyRequestID:        {},
	MetadataExtraKeyCause:            {},
	MetadataExtraKeyChanges:          {},
	MetadataExtraKeyTruncated:        {},
	MetadataExtraKeyPart:             {},
	MetadataExtraKeyParts:            {},
	MetadataExtraKeyHopOffset:        {},
	MetadataExtraKeySuppressed:       {},
	MetadataExtraKeySuppressedByType: {},
	MetadataExtraKeyOpenEndpoint:     {},
}

const (
	// MaxLineBytes is the largest audit line, trailing newline included, that
	// the [EventBuilder] aims to produce; a line of exactly this size is
	// within the limit. Container runtimes split longer stdout lines into
	// partial records, which breaks the event for a collector that does not
	// join them again. The builder splits and cuts events to stay within it,
	// except for one best-effort event when fields it never cuts are too
	// large; see the package doc's Size Limit section.
	MaxLineBytes = 16384

	// MaxActorStringBytes caps the JSON encoding of each actor string, each
	// subject enricher value, each component metadata.extra string, the
	// target id, each target extra value, the source type and value, each
	// source extra string, each change field name and each delegation hop's
	// issuer and subject. Actor strings come from token claims with no length
	// limit.
	MaxActorStringBytes = 256

	// MaxReasonBytes caps the reason token.
	MaxReasonBytes = 64

	// maxExtraKeys caps the keys each source adds: the subject enricher, the
	// target extra, the source extra and the component metadata.extra.
	maxExtraKeys = 16

	// maxExtraKeyBytes caps the length of a key each of those sources adds.
	// A longer key is dropped.
	maxExtraKeyBytes = 64

	// Byte budgets for the keys and values each source adds. Together with
	// the caps above they keep the fields every event repeats to about 10 KB
	// at worst, so a continuation has room for list entries: an entry with
	// long values is cut until it fits (see maxFieldValueBytes). Keys past a
	// budget, in sorted order, are dropped.
	enricherBudgetBytes    = 2048
	targetExtraBudgetBytes = 512
	sourceExtraBudgetBytes = 512
	componentBudgetBytes   = 2048

	// maxFieldValueBytes is the size above which a single change value or
	// member id is cut when it does not fit in an event on its own. It is
	// cut to this size, or, when its entry still does not fit in a
	// continuation, to half of it, and so on down to minFieldValueBytes.
	maxFieldValueBytes = 4096
	minFieldValueBytes = 256

	// targetLineBytes is the size the builder packs events to. It leaves
	// headroom under MaxLineBytes for the record time and level, which are
	// only known when the event is logged.
	targetLineBytes = 16000
)

// EventErrorsMetricName is the name of the counter [EventBuilder.NewEvent]
// increments each time it refuses to build an event. Its one attribute,
// "reason", is one of no_actor, invalid_outcome, invalid_reason,
// anonymous_invalid_outcome and too_large. Every increment but too_large is a
// defect in the calling code; too_large counts events built with
// [WithoutSplit] that did not fit in one line.
const EventErrorsMetricName = "stacklok.audit.event.errors"

// Values of the "reason" attribute on the [EventErrorsMetricName] counter.
const (
	eventErrorNoActor                 = "no_actor"
	eventErrorInvalidOutcome          = "invalid_outcome"
	eventErrorInvalidReason           = "invalid_reason"
	eventErrorAnonymousInvalidOutcome = "anonymous_invalid_outcome"
	eventErrorTooLarge                = "too_large"
)

// Errors returned by [EventBuilder.NewEvent]. Each is also counted on the
// [EventErrorsMetricName] counter.
var (
	// ErrNoActor means the event has no valid [Actor]: the context carries
	// none and none was passed with [WithActor], or the one passed with
	// [WithActor] is not [Actor.Valid]. Every audited request must have one;
	// set it with [ContextWithActor] or pass it with [WithActor].
	ErrNoActor = errors.New("audit: no actor in context")
	// ErrInvalidOutcome means the outcome is not one of [OutcomeSuccess],
	// [OutcomeFailure], [OutcomeError] and [OutcomeDenied], nor one the
	// builder declared with [WithExtraOutcomes].
	ErrInvalidOutcome = errors.New("audit: outcome is not success, failure, error, denied or a declared extra outcome")
	// ErrInvalidReason means the reason is not a lower snake case token of at
	// most [MaxReasonBytes] bytes.
	ErrInvalidReason = errors.New("audit: reason is not a bounded lower snake case token")
	// ErrAnonymousInvalidOutcome means an anonymous actor was given an
	// outcome other than [OutcomeDenied] or [OutcomeError] (or, on an event
	// built with [WithOpenEndpoint], [OutcomeSuccess]).
	ErrAnonymousInvalidOutcome = errors.New(
		"audit: anonymous actor outcome must be denied or error, or success on an open endpoint")
	// ErrTooLarge means an event built with [WithoutSplit] does not fit in
	// one line of [MaxLineBytes], even with the cuts the builder makes.
	ErrTooLarge = errors.New("audit: event does not fit in one line and splitting is off")
)

var reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// IsValidOutcome reports whether outcome is in the closed outcome set. An
// [EventBuilder] also accepts the outcomes declared with
// [WithExtraOutcomes].
func IsValidOutcome(outcome string) bool {
	switch outcome {
	case OutcomeSuccess, OutcomeFailure, OutcomeError, OutcomeDenied:
		return true
	default:
		return false
	}
}

// IsValidReason reports whether reason is a lower snake case token of at
// most [MaxReasonBytes] bytes, such as "not_found".
func IsValidReason(reason string) bool {
	return len(reason) <= MaxReasonBytes && reasonPattern.MatchString(reason)
}

// SubjectEnricher returns extra subjects keys for an event, derived from the
// request context. It can never set or override an actor key: any key it
// returns that the builder writes from the [Actor] is dropped, whether or not
// the actor sets it.
type SubjectEnricher func(ctx context.Context) map[string]string

// Target names the resource an event acted on.
type Target struct {
	// Type is the kind of resource, such as "widget".
	Type string
	// ID is the resource's stable id. An id longer than
	// [MaxActorStringBytes] is cut and recorded in metadata.extra.truncated.
	ID string
	// Name is the resource's name, when it has one. It is omitted when empty.
	Name string
	// Extra holds further keys that identify the target, such as the
	// endpoint and method of an API call. They are written to the target map
	// beside type, id and name, which they cannot replace, and are bounded
	// as the package doc's Size Limit section describes.
	Extra map[string]string
}

// BuilderOption configures [NewEventBuilder].
type BuilderOption func(*builderConfig)

type builderConfig struct {
	enricher      SubjectEnricher
	meterProvider metric.MeterProvider
	sourceName    string
	outcomes      map[string]struct{}
}

// WithExtraOutcomes declares outcomes the builder accepts beyond success,
// failure, error and denied, such as "unknown" for a call whose result never
// came back. Prefer an existing outcome with a [WithReason] token where one
// fits, since every reader of the trail must learn each extra outcome. Each
// must be a lower snake case token of at most [MaxReasonBytes] bytes:
// [NewEventBuilder] panics on any other value, such as "Unknown", since it
// is a programming error that would otherwise surface only later, as
// [ErrInvalidOutcome] from NewEvent. An anonymous actor's outcome is still
// denied or error (or, on an event built with [WithOpenEndpoint], success).
// Declare the same outcomes to the audittest checker.
func WithExtraOutcomes(outcomes ...string) BuilderOption {
	return func(c *builderConfig) {
		for _, o := range outcomes {
			if !IsValidReason(o) {
				panic(fmt.Sprintf("audit: WithExtraOutcomes: %q is not a lower snake case token of at most %d bytes",
					o, MaxReasonBytes))
			}
			if c.outcomes == nil {
				c.outcomes = make(map[string]struct{})
			}
			c.outcomes[o] = struct{}{}
		}
	}
}

// WithSubjectEnricher sets a [SubjectEnricher] that adds component keys to
// every event's subjects.
func WithSubjectEnricher(enricher SubjectEnricher) BuilderOption {
	return func(c *builderConfig) { c.enricher = enricher }
}

// WithBuilderMeterProvider sets the meter provider used for the
// [EventErrorsMetricName] counter. The default is the global provider
// returned by [otel.GetMeterProvider]. A nil provider keeps the default.
func WithBuilderMeterProvider(mp metric.MeterProvider) BuilderOption {
	return func(c *builderConfig) {
		if mp != nil {
			c.meterProvider = mp
		}
	}
}

// WithSourceName sets the value of the default event source, whose type is
// [SourceTypeLocal]. The default is the host name, which in a Kubernetes pod
// is the pod name.
func WithSourceName(name string) BuilderOption {
	return func(c *builderConfig) { c.sourceName = name }
}

// EventBuilder builds audit events that carry the actor from the request
// context and keep each line within [MaxLineBytes], save for one best-effort
// event when fields the builder never cuts are too large (see
// [EventBuilder.NewEvent]). Create one per component with [NewEventBuilder];
// it is safe for concurrent use.
type EventBuilder struct {
	component string
	enricher  SubjectEnricher
	source    EventSource
	outcomes  map[string]struct{}
	errors    metric.Int64Counter
}

// NewEventBuilder returns an [EventBuilder] for component, the name of the
// emitting service, such as "example-service". It panics when an option is
// given an invalid value, as [WithExtraOutcomes] describes.
func NewEventBuilder(component string, opts ...BuilderOption) *EventBuilder {
	cfg := builderConfig{}
	if host, err := os.Hostname(); err == nil {
		cfg.sourceName = host
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.meterProvider == nil {
		cfg.meterProvider = otel.GetMeterProvider()
	}
	counter := newCounter(cfg.meterProvider, EventErrorsMetricName,
		"Number of audit events the event builder refused to build.", "{event}")
	return &EventBuilder{
		component: component,
		enricher:  cfg.enricher,
		source:    EventSource{Type: SourceTypeLocal, Value: cfg.sourceName},
		outcomes:  cfg.outcomes,
		errors:    counter,
	}
}

// EventOption sets an optional input of [EventBuilder.NewEvent].
type EventOption func(*eventInput)

type eventInput struct {
	reason     string
	changes    []Change
	cause      string
	chain      *DelegationChain
	payload    json.RawMessage
	source     *EventSource
	extra      map[string]any
	actor      *Actor
	auditID    string
	occurredAt time.Time
	noSplit    bool
	// openEndpoint is set by [WithOpenEndpoint].
	openEndpoint bool
}

// WithActor sets the event's actor, in place of the one in the context. Use
// it for a record built away from the request that caused it, such as from
// stored session state, where the verified actor is at hand but the
// request's context is not. Use it too for an actor an [ActorResolver]
// returned, when the request's context does not carry the actor because the
// audit code runs outside authentication. The same rules apply: an actor
// that is not [Actor.Valid] is refused with [ErrNoActor].
func WithActor(actor Actor) EventOption {
	return func(in *eventInput) { in.actor = &actor }
}

// WithAuditID sets the first event's audit id, in place of a new one, for a
// component that re-sends a record or that another record points at, and
// so needs the id to be stable. Continuation events still get new ids and
// point at it. An empty id is ignored. The builder never cuts the id, so it
// should be a bounded identifier such as a UUID.
func WithAuditID(auditID string) EventOption {
	return func(in *eventInput) { in.auditID = auditID }
}

// WithOccurredAt sets the event's loggedAt, in place of the time NewEvent is
// called, for an event built before or after the moment it records, such as
// one built before a transaction commits. The time is written in UTC. A zero
// time is ignored.
func WithOccurredAt(t time.Time) EventOption {
	return func(in *eventInput) { in.occurredAt = t }
}

// WithoutSplit makes NewEvent return exactly one event, or refuse with
// [ErrTooLarge] when the event does not fit in one line of [MaxLineBytes]
// even after the cuts the package doc's Size Limit section describes. Use
// it where one record must be one event, joined by one audit id.
func WithoutSplit() EventOption {
	return func(in *eventInput) { in.noSplit = true }
}

// WithOpenEndpoint marks the event as recording an action on an endpoint
// that is unauthenticated by design, such as OAuth dynamic client
// registration (RFC 7591), and sets metadata.extra.open_endpoint to true on
// every event the call returns. With the mark, an anonymous actor
// ([NewAnonymousActor]) may also have the outcome [OutcomeSuccess]; without
// it, a successful anonymous event is refused with
// [ErrAnonymousInvalidOutcome], so a request handler cannot record one by
// accident. Pass it only where the endpoint accepts callers nobody
// verified.
//
// A successful anonymous event is not a refusal: a [RefusalLimiter] writes
// it straight through and does not count it, so the endpoint bounds its own
// volume. An anonymous denied or error event shares the limiter's anonymous
// budget ([AnonymousRefusalBudget]), with or without the mark.
func WithOpenEndpoint() EventOption {
	return func(in *eventInput) { in.openEndpoint = true }
}

// WithReason sets metadata.extra.reason, a bounded lower snake case token
// that details the outcome, such as "conflict" or "not_found". It is never
// free text, an error message, or a value the caller controls.
func WithReason(reason string) EventOption {
	return func(in *eventInput) { in.reason = reason }
}

// WithChanges records the fields the action changed, in metadata.extra.changes.
// Repeated calls append.
func WithChanges(changes ...Change) EventOption {
	return func(in *eventInput) { in.changes = append(in.changes, changes...) }
}

// WithCause sets metadata.extra.cause to the audit id of the event that
// caused this one, such as the deletion that cascaded to this resource.
func WithCause(auditID string) EventOption {
	return func(in *eventInput) { in.cause = auditID }
}

// WithDelegation attaches the actor's RFC 8693 delegation chain. A chain too
// long for one event is split across continuation events.
func WithDelegation(chain *DelegationChain) EventOption {
	return func(in *eventInput) { in.chain = chain }
}

// WithPayload attaches a captured request or response payload as the event's
// data. Record a payload only when the operator has turned payload capture
// on. The builder copies it, and keeps a payload that is not valid JSON,
// such as a form-encoded body, as a JSON string. It is the first value cut
// when an event is too large, and is then replaced by a JSON string holding
// its leading bytes.
func WithPayload(payload json.RawMessage) EventOption {
	return func(in *eventInput) { in.payload = payload }
}

// WithSource overrides the default source, which is [SourceTypeLocal] with
// the builder's source name. A component that records a client network
// address should use the connection's remote address only, never a
// forwarding header a client can set. [EventBuilder.NewRefusal] ignores it;
// a refusal's source is always the builder's local source.
func WithSource(source EventSource) EventOption {
	return func(in *eventInput) {
		in.source = &source
	}
}

// WithExtra adds component keys to metadata.extra, bounded in number, key
// length and total size as the package doc's Size Limit section describes.
// A key the builder writes itself, such as "reason" or "request_id", is
// dropped. Repeated calls merge.
func WithExtra(extra map[string]any) EventOption {
	return func(in *eventInput) {
		if in.extra == nil {
			in.extra = make(map[string]any, len(extra))
		}
		for k, v := range extra {
			in.extra[k] = v
		}
	}
}

// NewEvent builds the audit event for an action, with the actor taken from
// ctx or set with [WithActor]. It returns one event, or, when the event's
// lists do not fit in one line of [MaxLineBytes], the first event followed by
// continuation events. Log every returned event, in order, with [LogEvents],
// or with [RefusalLimiter.LogEvents] when the actor may be anonymous: an
// anonymous event is bounded only when written through the limiter.
//
// When the fields every event repeats, which the builder never cuts (such
// as the type or the request id), leave no room for a list entry in a
// continuation, NewEvent returns a single best-effort event with every
// entry. That event can exceed [MaxLineBytes]; the package doc's Size Limit
// section describes the case.
//
// It returns an error and no event, and increments the
// [EventErrorsMetricName] counter, when there is no valid actor
// ([ErrNoActor]), the outcome is neither in the closed set nor declared with
// [WithExtraOutcomes] ([ErrInvalidOutcome]), the reason is not a bounded
// token ([ErrInvalidReason]), an anonymous actor has an outcome other than
// denied or error (or, on an event built with [WithOpenEndpoint], success)
// ([ErrAnonymousInvalidOutcome]), or an event built with
// [WithoutSplit] does not fit in one line ([ErrTooLarge]).
func (b *EventBuilder) NewEvent(
	ctx context.Context,
	eventType string,
	target Target,
	outcome string,
	opts ...EventOption,
) ([]*AuditEvent, error) {
	in := eventInput{}
	for _, opt := range opts {
		opt(&in)
	}
	events, _, err := b.build(ctx, eventType, target, outcome, &in)
	return events, err
}

// build validates the inputs and builds the events, returning the actor it
// resolved from in or ctx.
func (b *EventBuilder) build(
	ctx context.Context,
	eventType string,
	target Target,
	outcome string,
	in *eventInput,
) ([]*AuditEvent, Actor, error) {
	actor, ok := ActorFromContext(ctx)
	if in.actor != nil {
		actor, ok = *in.actor, in.actor.Valid()
	}
	switch {
	case !ok:
		return nil, Actor{}, b.recordError(ctx, eventErrorNoActor, ErrNoActor)
	case !b.validOutcome(outcome):
		return nil, Actor{}, b.recordError(ctx, eventErrorInvalidOutcome, ErrInvalidOutcome)
	case in.reason != "" && !IsValidReason(in.reason):
		return nil, Actor{}, b.recordError(ctx, eventErrorInvalidReason, ErrInvalidReason)
	case actor.kind == PrincipalKindAnonymous && !anonymousOutcomeAllowed(outcome, in.openEndpoint):
		return nil, Actor{}, b.recordError(ctx, eventErrorAnonymousInvalidOutcome, ErrAnonymousInvalidOutcome)
	}

	p := b.newPlan(ctx, actor, eventType, target, outcome, in)
	events, ok := p.build()
	if !ok {
		return nil, Actor{}, b.recordError(ctx, eventErrorTooLarge, ErrTooLarge)
	}
	return events, actor, nil
}

// anonymousOutcomeAllowed reports whether an anonymous actor may have
// outcome: denied or error, or success on an event marked with
// [WithOpenEndpoint].
func anonymousOutcomeAllowed(outcome string, openEndpoint bool) bool {
	switch outcome {
	case OutcomeDenied, OutcomeError:
		return true
	case OutcomeSuccess:
		return openEndpoint
	default:
		return false
	}
}

func (b *EventBuilder) validOutcome(outcome string) bool {
	_, extra := b.outcomes[outcome]
	return extra || IsValidOutcome(outcome)
}

// LogEvents logs every event, in order, at [LevelAudit]: the events one
// [EventBuilder.NewEvent] call returned. Logging only the first would lose
// the continuation events of a split set. It applies no limit: write events
// built with [EventBuilder.NewRefusal], and events whose actor may be
// anonymous, with [RefusalLimiter.LogEvents] instead.
func LogEvents(ctx context.Context, logger *slog.Logger, events []*AuditEvent) {
	for _, e := range events {
		e.LogTo(ctx, logger, LevelAudit)
	}
}

// recordError counts an event the builder could not build, by reason, and
// returns err.
func (b *EventBuilder) recordError(ctx context.Context, reason string, err error) error {
	b.errors.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
	return err
}

// subjects returns the event's subjects: the actor's keys, each capped, then
// the enricher's non-actor keys, bounded in number and each capped.
func (b *EventBuilder) subjects(ctx context.Context, actor Actor) (map[string]string, []truncation) {
	var records []truncation
	out := make(map[string]string)
	for k, v := range actor.subjects() {
		out[k] = capValue("subjects."+k, v, &records)
	}
	if b.enricher != nil {
		enriched := b.enricher(ctx)
		values := make(map[string]any, len(enriched))
		for k, v := range enriched {
			values[k] = v
		}
		kept, enricherRecords := boundedExtra("subjects", contractSubjectKeys, enricherBudgetBytes, values)
		for k, v := range kept {
			out[k] = v.(string) // string in, string out
		}
		records = append(records, enricherRecords...)
	}
	return out, records
}
