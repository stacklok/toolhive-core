// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

/*
Package audit provides audit event structures and utilities for the ToolHive
ecosystem, ensuring NIST SP 800-53 compliance.

The core type is [AuditEvent], which captures the minimal information needed
to audit an event in a uniform, serializable format. Use [NewAuditEvent] to
create events with a generated audit ID and UTC timestamp, or
[NewAuditEventWithID] when the caller provides the ID.

# Event Structure

Each audit event records:
  - Type: a short identifier for what happened (e.g. "mcp_tool_call")
  - Source: where the request originated (network address, local process)
  - Outcome: success, failure, error, or denied
  - Subjects: identity of who triggered the event
  - Component: which system component logged the event
  - Target: optional target of the operation
  - Data: optional extra payload for forensic analysis

# Fluent Setters

Events built with [NewAuditEvent] support fluent setters for optional fields.
A component that audits its own actions should use the [EventBuilder]
instead (see Event Builder below), which takes the actor from the context
and enforces the rules that follow.

	event := audit.NewAuditEvent(
		"mcp_tool_call",
		audit.EventSource{Type: audit.SourceTypeNetwork, Value: "10.0.0.1"},
		audit.OutcomeSuccess,
		map[string]string{"user": "alice"},
		"my-service",
	).WithTarget(map[string]string{
		"type": "tool",
		"name": "calculator",
	})

# Delegation Chains

When an actor acted on behalf of another actor (RFC 8693 `act` claim), attach
a [DelegationChain] to the event via [AuditEvent.WithDelegationChain], or,
with the [EventBuilder], via the [WithDelegation] event option. The chain is
additive to the flat [AuditEvent.Subjects] map; Subjects remains the
backward-compatible identity map and is not modified by setting a chain.

Parse raw `act` claims with [ParseDelegationChain], which applies a defensive
depth cap ([DefaultMaxDelegationDepth], overridable via maxDepth) to bound the
size of the retained chain and of the emitted record — not parsing work, since
the caller has already decoded the claim — and reports explicit truncation
(Truncated/Omitted are never silently omitted). Per-hop identity is the issuer
(iss) and subject (sub) pair only: (iss, sub) is the only stable, unique actor
identifier (OpenID Connect Core §5.7), and RFC 8693 §6 calls for data
minimization. Any extra claims present on a hop are retained in memory for
inspection via [DelegatedActor.Extra] but are never serialized or logged, to
avoid leaking Personally Identifiable Information.

The chain is ordered outermost-first: Chain[0] is the current actor and the
last entry is the least recent (earliest) actor. The delegating end user is
not part of the chain — it is the token's top-level sub, recorded in Subjects.
Only the top-level event claims and Chain[0] should drive access-control
decisions; prior hops are informational only (RFC 8693 §4.1) and exist for
audit.

An event the [EventBuilder] split into continuations, as the Size Limit
section describes, may carry only part of the chain. Each such event that
carries hops also carries metadata.extra.hop_offset, the index of its first
hop in the full chain, and only the event with offset 0 has the current
actor as chain[0]. A rule keyed on chain[0] should check the offset.

Parsing never fails: an audit record must be producible for exactly the
tokens that violate expectations, since a malformed delegation assertion from
a signature-validated token is itself security-relevant (it indicates an
issuer bug or tampering), and dropping the record would let malformed input
suppress audit (CWE-223, CWE-778). Non-conformant input is recorded on the
chain via Malformed and a low-cardinality MalformedReason, with all hops that
parsed successfully preserved. Strict rejection of malformed `act` claims
belongs on the token-issuance path, not in the audit sink; consumers that
alert can key on the malformed field.

# Logging

Use [AuditEvent.LogTo] to emit the event to a [log/slog.Logger] at a
specified level. This produces structured JSON output suitable for audit log
collection.

# Audit Handler Middleware

A service that already has one operator logger does not need a second logger
for audit events. [HandlerMiddleware] wraps the service's [log/slog.Handler]
so that [LevelAudit] records go to a dedicated audit writer, while every other
record goes to the wrapped handler unchanged. Register it with
logging.WithHandlerMiddleware when building the logger, as the last
middleware:

	logger := logging.New(
		logging.WithLevel(slog.LevelWarn),
		logging.WithHandlerMiddleware(traceContextMiddleware),
		logging.WithHandlerMiddleware(audit.HandlerMiddleware(
			audit.WithEnabled(cfg.AuditEnabled),
			audit.WithMeterProvider(meterProvider),
		)), // must be last
	)

	event := audit.NewAuditEvent("widgets.widget.update", source,
		audit.OutcomeSuccess, subjects, "example-service")
	event.LogTo(ctx, logger, audit.LevelAudit)

The middleware behaves as follows, and each rule has a reason:

  - Audit records are written to [os.Stdout] by default (override with
    [WithWriter]); operator records keep their own output, normally
    stderr. Keeping audit events on their own stream lets a log collector
    ship them without parsing operator output.
  - Each audit record is one JSON line, whatever format the operator logger
    uses. The level is rendered as "AUDIT" rather than slog's "INFO+2", and
    every line carries logger=audit, so a collector selects audit events from
    every service with a single rule. Only the middleware stamps logger=audit;
    lines written through [NewAuditLogger] do not carry it.
  - Audit records ignore the operator log level. A service running at warn or
    error still writes its audit events.
  - [WithEnabled] is the only gate. When it is false, Enabled reports
    [LevelAudit] as disabled, so slog neither constructs nor dispatches the
    record, and any audit record that reaches the handler is dropped.
  - Attributes and groups added with [log/slog.Logger.With] and
    [log/slog.Logger.WithGroup] apply to operator records only. An audit
    line contains only the fields of its event, plus time, level, msg and
    logger=audit, all at the top level, so
    request-scoped logger context cannot leak into or reshape the audit
    record.
  - The middleware must be registered last, making it the outermost handler.
    It handles audit records itself and never passes them to the handler it
    wraps, so no middleware registered before it can see, change or drop an
    audit record. A middleware registered after it would see audit records,
    and the library cannot prevent that.
  - The write is synchronous, and each record is written with one Write call
    under a lock shared by every handler built from one [HandlerMiddleware]
    result, so concurrent records never interleave. Applying two separate
    HandlerMiddleware results to one writer gives two locks; build the
    middleware once per writer. A failed or short
    write never returns an error to the caller and is never logged, so a
    broken audit stream neither fails the action being audited nor floods
    the operator output. Instead each failed record increments the
    [WriteFailuresMetricName] counter (no attributes) on the meter provider set
    with [WithMeterProvider], or the global provider by default. After a
    short write, the next record starts on a new line so it still parses.

# Actor From Context

Call sites do not pass the actor. The authentication middleware that verifies
a caller stores one [Actor] in the request context with [ContextWithActor],
and the [EventBuilder] writes every actor key of the event's subjects from it.
This removes the class of defect where a call site forgets the actor or names
it differently, and gives one place to change how actors are identified. A
record built away from the request that caused it, such as from stored
session state, passes its actor with [WithActor] instead.

A component whose audit code runs outside authentication, such as audit
middleware that wraps the authentication middleware, cannot read the actor
from the context it is given. It resolves the actor with an [ActorResolver]
and passes the result with [WithActor]; core never calls a resolver. The
[ActorResolver] doc comment sets out the contract every resolver keeps.
[ContextActorResolver] is the resolver for a component whose context does
carry the actor, and [Actor.Valid] means well-formed, not verified or
authenticated.

Each principal kind has its own constructor, and each writes a fixed set of
subjects keys, plus any optional field set with an [ActorOption]:

  - [NewUserActor]: principal_kind, user_id, issuer. The user id is the stable
    id the issuer assigns, never a mutable attribute such as an email, so the
    trail survives a rename.
  - [NewServiceAccountActor]: principal_kind, user_id.
  - [NewSCIMIssuerActor]: principal_kind, user_id and issuer (both the issuer
    id), token_fingerprint. The fingerprint is keyed, because a static token
    can be weak and an unkeyed hash kept for years can be guessed offline.
  - [NewSystemActor]: principal_kind, user_id (the fixed name of the
    runnable). Only work that no caller started, such as a boot-time job,
    builds one.
  - [NewAnonymousActor]: principal_kind and never user_id. It stands for a
    caller nobody verified, in one of two cases. An authentication refusal
    builds one, with the outcome denied, or error when the service failed
    before it could verify the caller. The handler of an endpoint that is
    unauthenticated by design, such as OAuth dynamic client registration,
    builds one for an action that succeeded, and marks the event with
    [WithOpenEndpoint], which writes metadata.extra.open_endpoint; only an
    event with that mark may pair the anonymous actor with the outcome
    success.

A [SubjectEnricher], set with [WithSubjectEnricher], adds component keys to
the subjects. It can never set an actor key: any it returns is dropped, so an
enricher cannot give an anonymous event a user id. Its keys are bounded as
Size Limit describes.

The component generates a request id when a request arrives and stores it
with [ContextWithRequestID]; the builder copies it to
metadata.extra.request_id, which joins the event to the access logs. It never
reuses an id the client sent, because a client can choose it. A component may
also record the id a client sent, such as an X-Request-ID header, in its
source extra keys; that value is the client's claim, and a reader must not
treat it as the same as metadata.extra.request_id even when the key names
match.

# Event Builder

[EventBuilder.NewEvent] takes the context, the type, the [Target], the
outcome and optional inputs, and returns the events to log:

	builder := audit.NewEventBuilder("example-service",
		audit.WithBuilderMeterProvider(meterProvider))

	// In the authentication middleware:
	ctx = audit.ContextWithActor(ctx, audit.NewUserActor(userID, issuer))
	ctx = audit.ContextWithRequestID(ctx, requestID)

	// At the call site:
	events, err := builder.NewEvent(ctx, "widgets.widget.update",
		audit.Target{Type: "widget", ID: widget.ID, Name: widget.Name},
		audit.OutcomeSuccess,
		audit.WithChanges(
			audit.FieldChange("color", "blue", "red"),
			audit.SecretFieldChange("api_key"),
			audit.MembersChange("owners", added, removed),
		),
	)
	if err != nil {
		return err // a defect in the call site; see below
	}
	audit.LogEvents(ctx, logger, events)

Every event it builds has metadata.extra.schema_version equal to
[SchemaVersion], a new audit id and a UTC loggedAt. A component that re-sends
a record, or that builds an event before or after the moment it records,
sets the first event's audit id with [WithAuditID] and the time with
[WithOccurredAt]. The default source is
[SourceTypeLocal] with the host name, which in a Kubernetes pod is the pod
name; override it with [WithSourceName] or, per event, [WithSource].

NewEvent refuses to build an event, returns an error and no event, and
increments the [EventErrorsMetricName] counter with a "reason" attribute,
when:

  - the event has no actor, or a non-anonymous actor with no user id, in
    the context or passed with [WithActor] ([ErrNoActor], reason no_actor). Every audited request needs a known
    actor;
  - the outcome is not success, failure, error or denied, nor one the
    builder declared with [WithExtraOutcomes] ([ErrInvalidOutcome], reason
    invalid_outcome). The set is closed so a SIEM rule can enumerate it.
    Prefer an existing outcome with a reason where one fits: a write that
    found no row is a failure with reason "not_found", and a call that
    returned an error result inside a successful response is a failure with
    a reason naming it. Declare an extra outcome, such as "unknown" for a
    call whose result never came back, only when no existing one is true;
  - the reason set with [WithReason] is not a lower snake case token of at
    most 64 bytes ([ErrInvalidReason], reason invalid_reason). A reason is a
    bounded token such as "not_found", never free text, an error message or
    a value the caller controls;
  - an anonymous actor has an outcome other than denied or error (or, on
    an event built with [WithOpenEndpoint], success)
    ([ErrAnonymousInvalidOutcome], reason anonymous_invalid_outcome). The
    mark keeps a request handler from recording a successful anonymous
    action by accident;
  - the event was built with [WithoutSplit] and does not fit in one line
    ([ErrTooLarge], reason too_large).

Component keys passed with [WithExtra] go to metadata.extra, bounded as
Size Limit describes. A key the builder writes itself, such as "reason" or
"request_id", is dropped, so a component cannot forge one.

[WithDelegation] attaches the actor's delegation chain (see Delegation
Chains). Its hops are a list, split across continuation events like the
change list when they do not fit.

# Change Detail

[WithChanges] records what a write changed in metadata.extra.changes.
[FieldChange] records a field's value before and after the write, so the trail
shows every value a field has held. [MembersChange] records the ids of the
members added and removed. [SecretFieldChange] records a secret-bearing field
by name only: it has no slot for a value, so a call site cannot put a secret
in the trail by mistake. [WithCause] links an event to the event that caused
it, such as the deletion that cascaded to it.

# Size Limit

Container runtimes split a stdout line longer than 16 KiB into partial
records, and a collector that does not join them breaks the event. The
builder therefore keeps each line, measured with the audit handler
middleware's own renderer and newline included, within [MaxLineBytes]. It
packs to 16,000 bytes, which leaves headroom for the record time.

  - Each actor string, enricher value and component string value is cut so
    that its JSON encoding takes at most [MaxActorStringBytes], because
    actor strings come from token claims with no length limit. The target
    id, the source type and value, each source extra string, each change
    field name and each delegation hop's issuer and subject are capped the
    same way, and so is each target extra value set in [Target.Extra]. A
    composite value, such as a map, is never cut, since a cut
    encoding is no longer the value: it is kept whole if it fits its
    source's budget, and dropped otherwise.
  - Each of the four sources of extra keys (the subject enricher, the
    target extra, the source extra and the component keys passed with
    [WithExtra]) keeps at most 16 keys, in sorted key order. A key longer
    than 64 bytes is dropped, and so is each key past the source's byte
    budget, counted over its encoded keys and values: 2 KiB for the
    enricher and the component keys, 512 bytes for the target extra and the
    source extra. These inputs at their caps still
    leave room for list entries.
  - The change list, the member ids and the delegation chain are split, never
    cut, so an auditor can still find when a given member was added. When they
    do not fit, the first event is followed by continuation events. Each has
    its own audit id, sets metadata.extra.cause to the first event's audit id,
    and repeats the type, outcome, reason, request id, actor and the target's
    type and id. Every event of the set carries metadata.extra.part and
    metadata.extra.parts, and each list entry appears in exactly one of them.
    Each event of the set that carries delegation hops also carries
    metadata.extra.hop_offset, the index of its first hop in the full chain,
    so only the event with offset 0 has the current actor as chain[0]. The
    first event keeps the caller's cause, the component keys, the payload
    and the target name.
  - Any other overflow is cut, in order: the payload set with [WithPayload],
    which becomes a JSON string of its leading bytes; then the target name;
    then each change value or member id whose encoding is over 4 KiB, cut to
    4 KiB, when its entry does not fit in an event on its own. If the entry
    still does not fit in a continuation, as when both values of a change
    are long and every source is at its cap, its values over 2 KiB are cut
    to 2 KiB, then those over 1 KiB to 1 KiB, and so on down to 256 bytes.
    An entry that fits only in a continuation moves there whole. Sizes are
    measured in encoded bytes, so characters JSON escapes count in full.
  - The builder never cuts the audit id, the time, the type, the outcome, the
    reason, the request id, the actor (beyond its cap), the cause, the
    component or the target type. These are set by the component, not the
    caller, and normally take a few hundred bytes. If the fields every event
    repeats leave no room for a list entry, which takes an oversized value
    among these, the builder returns a single event, best effort, rather
    than one oversized event per list entry. That event keeps every entry,
    with each value over 4 KiB still cut, and cuts nothing that would not
    help.

Log every event of a set, in order; [LogEvents] does. The audit handler
middleware writes each event as its own line, so a failed write loses that
event only: the [WriteFailuresMetricName] counter records it, and a reader
sees the set is incomplete because fewer events share the first event's
audit id (as their own or as their cause) than metadata.extra.parts says. A
component whose delivery must never leave part of a record builds it with
[WithoutSplit], which returns one event or refuses with [ErrTooLarge].

Each value cut by these rules is listed in metadata.extra.truncated with
its field name, original length and the SHA-256 digest of the full value. A
digest lets an auditor match a value they already hold; it does not recover
the value. Each key dropped for its length, its count, its source's budget
or a value that cannot be encoded is listed with its field name and the
length of its value, and no digest: the value appears nowhere else in the
trail, and an unsalted digest of a short value, such as a token, can be
reversed by guessing. At most 4 dropped keys of one source are listed
individually; one summary record, whose field is the source, counts the
rest and digests their sorted names. Two kinds of key are dropped without a
record, because they are expected rather than lost: an empty key, and a key
the source may not set, such as an actor key an enricher returns or a
metadata.extra key the builder writes.

# Refusal Limiter

A refusal event records an action that the component refused before it ran,
such as a request that failed an authorization check. Any caller can cause
one, including an unauthenticated one, so refusal events must not let a
caller flood the audit trail. A [RefusalLimiter] bounds them the same way in
every component, and a counter still counts every refusal.

Only the call site knows that the action did not run, so the call site marks
a refusal by building it with [EventBuilder.NewRefusal]. The limiter never
infers a refusal from the outcome: a call that ran and failed is recorded
every time. A refusal's outcome is always denied, and it is always one event.
Its source is always the builder's local source, because a refusal never
records a client network address: behind a proxy every connection has the
proxy's address, so the address would not tell callers apart. The request id
joins the event to the access logs, which hold the real address.

Build one limiter per process, write every event through it and close it on
shutdown. There is no package-level instance:

	limiter := audit.NewRefusalLimiter(logger, "example-service",
		audit.WithRefusalMeterProvider(meterProvider))
	defer limiter.Close()

	// At a call site that refuses an action:
	events, err := builder.NewRefusal(ctx, "widgets.widget.delete",
		audit.Target{Type: "widget", ID: widget.ID},
		audit.WithReason("forbidden"))
	if err != nil {
		return err
	}
	limiter.LogEvents(ctx, events)

Pass the limiter the same component name as the [EventBuilder], and, with
[WithRefusalSourceName], the same source name as the builder's
[WithSourceName]. Both source names default to the host name. The limiter
writes its summaries with them.
[EventBuilder.NewRefusal] returns the errors NewEvent returns other than
the outcome errors. Because a refusal is never split, one whose fields do
not fit in one line returns [ErrTooLarge], and no event is built for it.

The package-level [LogEvents] applies no limit and counts nothing, so a
refusal or an anonymous event written with it is not bounded.

[RefusalLimiter.LogEvents] writes an event built with [EventBuilder.NewEvent]
straight through, every time, unless its actor is anonymous. An anonymous
event built with NewEvent, [WithOpenEndpoint] and the outcome success is
written straight through too, and not counted: it records an action that
ran, not a refusal, and the open endpoint bounds its own volume. The limiter
bounds the rest as follows, and each rule has a reason:

  - An authenticated refusal is keyed by its actor's principal kind, issuer
    and user id, its type, its reason, and its target's type and id. The
    actor and target parts are SHA-256 digests of the full values, so two
    long target ids that the builder cuts to the same value are still two
    keys. The target's name and extra are not part of the key. The first refusal for a key is written and opens a window of
    [RefusalWindow], one minute. The key's other refusals in the window are
    not written. When the window closes, a summary is written if any were
    suppressed: it has the type, outcome, actor, target and reason of the
    first refusal, and metadata.extra.suppressed holds the number of refusals
    it stands for. A summary is built from the stored key, not from a
    request, so it has no request id. An authenticated actor has no other
    cap: it is accountable, so every target it was refused on appears in the
    trail.
  - Every other event with an anonymous actor shares one budget of
    [AnonymousRefusalBudget] lines, 100, per window, whether it is a refusal
    (denied) or a failure before the caller could be verified (error), with
    or without the open endpoint mark. The window opens at the first
    anonymous event the limiter bounds. The first 99 lines are written, and
    one slot is kept for the overflow summary, which is written at the
    window's close if any event was suppressed. Its type is
    [RefusalOverflowEventType], its actor is anonymous with no issuer, its
    outcome is denied, metadata.extra.suppressed holds the total and
    metadata.extra.suppressed_by_type the count per event type, which sum to
    the total. Past 32 event types, the rest are counted under "other", so
    the summary stays one bounded line. An event split across continuation
    events takes one line of the budget per event, and is written whole or
    not at all. Anonymous refusals have no per-key window, so each written
    event keeps its own issuer and token fingerprint, and a replayed token
    is not hidden behind an earlier refusal at the same issuer. Once the
    budget is spent, though, every later anonymous event in the window is
    only counted in the overflow summary, with no issuer, fingerprint or
    request id, so a burst can hide what follows it until the window
    closes.
  - The limiter holds a window for at most [MaxRefusalKeys], 10,000,
    authenticated keys at once. A refusal for a new key past that bound is
    written with no window and no stored state. This bounds memory and hides
    nothing, but while the limiter holds 10,000 keys, refusals for other
    keys are written every time: a caller that fills the table with distinct
    targets is not limited further. Such a caller is authenticated, so every
    line names it. A window's state is freed when it closes.
  - A goroutine writes each summary when its window closes, even when no
    later refusal arrives. [RefusalLimiter.Close] writes the summary of every
    open window, then stops it. After Close, a refusal is not written.
    Summaries pending when a process exits without Close are lost; the
    counter is the record of the refusals they stood for.
  - Each limited event that reaches the limiter with a source other than
    [SourceTypeLocal], such as an anonymous event built with NewEvent and
    [WithSource], is written with the limiter's local source instead. The
    limiter writes a copy; the caller's event keeps its source.
  - Each refusal given to the limiter, written or not, increments the
    [RefusalsMetricName] counter with the attributes "type", the event type,
    and "recorded", true when the limiter passed its events to the logger.
    The handler's enable gate or a failed write can still drop an event
    counted as recorded; the [WriteFailuresMetricName] counter counts the
    failed writes. It counts refusals, not lines: an anonymous event built with
    NewEvent and split across continuation events is one refusal, passed on
    or suppressed whole, so the recorded total equals the refusal lines
    passed on, summaries aside, only when no such set is passed on. Every
    refusal built with NewRefusal is one line. Summaries are
    not counted. The reason is not an attribute, since its values are not a
    closed set.

The limits apply per limiter, so each replica of a component bounds its own
refusals; there is no limit shared across replicas.

# Conformance Helper

The audittest subpackage checks a component's audit output against these
rules. Each component runs it in its unit tests against every event type it
declares; see that package for the checks.

# Well-Known Constants

The package defines well-known constants for event types, outcomes, source
types, target types, and map keys used in Subjects, Target, Source.Extra,
and Metadata.Extra fields. Using these constants ensures consistency across
the ToolHive ecosystem.

# Stability

This package is Alpha stability. The API may change without notice.
See the toolhive-core README for stability level definitions.
*/
package audit
