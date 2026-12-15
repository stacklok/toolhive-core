// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// The bounds a [RefusalLimiter] applies. They are fixed, so every component
// bounds refusal events the same way.
const (
	// RefusalWindow is the length of each refusal window. A window starts at
	// the first refusal it covers.
	RefusalWindow = time.Minute

	// AnonymousRefusalBudget is the number of lines a [RefusalLimiter]
	// writes per [RefusalWindow] for anonymous events, the overflow summary
	// included: at most AnonymousRefusalBudget-1 events, then the summary.
	AnonymousRefusalBudget = 100

	// MaxRefusalKeys is the number of authenticated refusal keys a
	// [RefusalLimiter] holds a window for at once. A refusal for a new key
	// past it is written with no window, so while the limiter holds this many
	// keys, refusals for other keys are not limited.
	MaxRefusalKeys = 10000

	// RefusalOverflowEventType is the type of the summary a
	// [RefusalLimiter] writes for the anonymous events past its budget.
	RefusalOverflowEventType = "audit.anonymous_refusal.overflow"

	// RefusalsMetricName is the name of the counter a [RefusalLimiter]
	// increments once for each refusal it is given, written or not. Its
	// attributes are "type", the event type, and "recorded", true when the
	// limiter passed the refusal's events to its logger. The handler's enable
	// gate or a failed write can still drop an event counted as recorded. A refusal is one call to
	// [RefusalLimiter.LogEvents]: an anonymous event built with
	// [EventBuilder.NewEvent] and split across continuation events is one
	// refusal written as several events. Summaries are not counted.
	RefusalsMetricName = "stacklok.audit.refusals"

	// maxOverflowTypes caps the event types an overflow summary counts by
	// name, so the summary stays one bounded line. The rest are counted
	// under overflowOtherType.
	maxOverflowTypes = 32

	// overflowOtherType is the suppressed_by_type key that counts the
	// event types past maxOverflowTypes.
	overflowOtherType = "other"
)

// refusalKey is the key an authenticated refusal is limited by. The actor's
// issuer and id, and the target's type and id, are hashed, so a key's size
// does not depend on them, and they are hashed in full, so two long values
// that share a prefix the builder cuts them to are still two keys.
type refusalKey struct {
	kind      PrincipalKind
	actor     [sha256.Size]byte
	eventType string
	reason    string
	target    [sha256.Size]byte
}

// NewRefusal builds the audit event for an action the component refused
// before it ran, such as a request that failed an authorization check, and
// marks it as a refusal so a [RefusalLimiter] bounds it. Write the events it
// returns with [RefusalLimiter.LogEvents]. Only the call site knows that the
// action did not run, so a limiter never infers a refusal from the outcome:
// an event built with [EventBuilder.NewEvent] is never limited, unless its
// actor is anonymous and it is not a success built with [WithOpenEndpoint].
//
// A refusal's outcome is always [OutcomeDenied]. Set the reason with
// [WithReason]: the limiter keys an authenticated refusal by its actor's
// principal kind, issuer and id, its type, its reason, and its target's type
// and id. The target's name and extra are not part of the key, so put
// anything that tells two targets apart in the type or the id. A refusal is always one event, as if built with
// [WithoutSplit], so it can be counted as one line. Its source is always the
// builder's local source and a [WithSource] option is ignored, because a
// refusal never records a client network address: any caller can cause one,
// and behind a proxy the address would not tell callers apart.
//
// It returns the errors [EventBuilder.NewEvent] returns, other than
// [ErrInvalidOutcome] and [ErrAnonymousInvalidOutcome].
func (b *EventBuilder) NewRefusal(
	ctx context.Context,
	eventType string,
	target Target,
	opts ...EventOption,
) ([]*AuditEvent, error) {
	in := eventInput{}
	for _, opt := range opts {
		opt(&in)
	}
	in.source = nil
	in.noSplit = true
	events, actor, err := b.build(ctx, eventType, target, OutcomeDenied, &in)
	if err != nil {
		return nil, err
	}
	events[0].refusal = &refusalKey{
		kind:      actor.kind,
		actor:     keyDigest(actor.issuer, actor.userID),
		eventType: eventType,
		reason:    in.reason,
		target:    keyDigest(target.Type, target.ID),
	}
	return events, nil
}

// keyDigest returns the SHA-256 digest of parts, each prefixed with its length
// so that no two lists of parts share an encoding.
func keyDigest(parts ...string) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// RefusalLimiterOption configures [NewRefusalLimiter].
type RefusalLimiterOption func(*refusalLimiterConfig)

type refusalLimiterConfig struct {
	meterProvider metric.MeterProvider
	sourceName    string
}

// WithRefusalMeterProvider sets the meter provider used for the
// [RefusalsMetricName] counter. The default is the global provider returned
// by [otel.GetMeterProvider]. A nil provider keeps the default.
func WithRefusalMeterProvider(mp metric.MeterProvider) RefusalLimiterOption {
	return func(c *refusalLimiterConfig) {
		if mp != nil {
			c.meterProvider = mp
		}
	}
}

// WithRefusalSourceName sets the value of the source, of type
// [SourceTypeLocal], on the summaries the limiter writes and on any refusal
// it is given with a source of another type. The default is the host name,
// which in a Kubernetes pod is the pod name. Pass the same name as to the
// [EventBuilder]'s [WithSourceName].
func WithRefusalSourceName(name string) RefusalLimiterOption {
	return func(c *refusalLimiterConfig) { c.sourceName = name }
}

// RefusalLimiter writes audit events to a logger and bounds the refusal
// events among them, so that callers, including unauthenticated ones, cannot
// flood the audit trail. Build one per process with [NewRefusalLimiter],
// write every event built with [EventBuilder.NewRefusal] through it, and
// [RefusalLimiter.Close] it on shutdown. It is safe for concurrent use. The
// package doc's Refusal Limiter section describes its bounds.
type RefusalLimiter struct {
	logger    *slog.Logger
	component string
	source    EventSource
	refusals  metric.Int64Counter
	// now returns the time admit judges windows by. It is time.Now, except
	// in tests.
	now func() time.Time

	mu        sync.Mutex
	closed    bool
	keys      map[refusalKey]*refusalWindow
	anonymous *anonymousWindow
	// deadlines holds one entry per open window, in the order the windows
	// close. Every window has the same length and starts when it is opened,
	// so appending keeps the order.
	deadlines []windowDeadline

	wake      chan struct{}
	done      chan struct{}
	stopped   chan struct{}
	closeOnce sync.Once
}

// refusalWindow is the state of one authenticated key's window.
type refusalWindow struct {
	// summary is the key's summary event, built from its first refusal,
	// without the fields set when it is written.
	summary *AuditEvent
	// count is the number of refusals in the window, the first included.
	count int64
}

// anonymousWindow is the state of the anonymous budget's window.
type anonymousWindow struct {
	lines      int
	suppressed int64
	byType     map[string]int64
}

// windowDeadline is when one window closes: the anonymous window if
// anonymous is set, otherwise the window of key.
type windowDeadline struct {
	at        time.Time
	anonymous bool
	key       refusalKey
}

// NewRefusalLimiter returns a [RefusalLimiter] that writes to logger at
// [LevelAudit]. component names the emitting service on the summaries it
// writes; pass the same name as to [NewEventBuilder]. The limiter starts a
// goroutine that writes each summary when its window closes; stop it with
// [RefusalLimiter.Close].
func NewRefusalLimiter(logger *slog.Logger, component string, opts ...RefusalLimiterOption) *RefusalLimiter {
	cfg := refusalLimiterConfig{}
	if host, err := os.Hostname(); err == nil {
		cfg.sourceName = host
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.meterProvider == nil {
		cfg.meterProvider = otel.GetMeterProvider()
	}
	counter := newCounter(cfg.meterProvider, RefusalsMetricName,
		"Number of refusals given to the audit refusal limiter, written or not.", "{refusal}")
	var discard []truncation
	l := &RefusalLimiter{
		logger:    logger,
		component: component,
		source: EventSource{
			Type:  SourceTypeLocal,
			Value: capValue("source.value", cfg.sourceName, &discard),
		},
		refusals: counter,
		now:      time.Now,
		keys:     make(map[refusalKey]*refusalWindow),
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
	}
	go l.run()
	return l
}

// LogEvents writes events, the events one [EventBuilder.NewEvent] or
// [EventBuilder.NewRefusal] call returned, at [LevelAudit], unless the
// limiter suppresses them.
//
// Events built with NewEvent whose actor is not anonymous are written every
// time, whatever their outcome, unchanged, and so are anonymous events built
// with NewEvent, [WithOpenEndpoint] and the outcome [OutcomeSuccess], which
// record an action that ran rather than a refusal. Every other set is a
// refusal: it is counted on the [RefusalsMetricName] counter and written only
// within the limiter's bounds. A refusal event whose source is not
// [SourceTypeLocal] is written with the limiter's local source instead; the
// caller's events are not modified. After [RefusalLimiter.Close], no refusal
// is written.
//
// The limiter decides under its lock and writes after releasing it, so a
// slow logger does not hold up refusals the limiter suppresses.
func (l *RefusalLimiter) LogEvents(ctx context.Context, events []*AuditEvent) {
	if len(events) == 0 {
		return
	}
	first := events[0] //nolint:gosec // G602 false positive - len(events) > 0 checked above
	anonymous := first.Subjects[SubjectKeyPrincipalKind] == string(PrincipalKindAnonymous)
	openSuccess := first.openEndpoint && first.Outcome == OutcomeSuccess
	if first.refusal == nil && (!anonymous || openSuccess) {
		LogEvents(ctx, l.logger, events)
		return
	}

	recorded, summaries := l.admit(first, anonymous, len(events))
	l.writeSummaries(summaries)
	if recorded {
		for _, e := range events {
			if e.Source.Type != SourceTypeLocal {
				e = l.withLocalSource(e)
			}
			e.LogTo(ctx, l.logger, LevelAudit)
		}
	}

	l.refusals.Add(ctx, 1, metric.WithAttributes(
		attribute.String("type", first.Type),
		attribute.Bool("recorded", recorded),
	))
}

// withLocalSource returns a copy of e with the limiter's local source, and
// without the records of the replaced source's values that the builder cut.
// e is not modified.
func (l *RefusalLimiter) withLocalSource(e *AuditEvent) *AuditEvent {
	c := *e
	c.Source = l.source
	records, ok := e.Metadata.Extra[MetadataExtraKeyTruncated].([]truncation)
	if !ok || !slices.ContainsFunc(records, isSourceRecord) {
		return &c
	}
	c.Metadata.Extra = maps.Clone(e.Metadata.Extra)
	if kept := slices.DeleteFunc(slices.Clone(records), isSourceRecord); len(kept) > 0 {
		c.Metadata.Extra[MetadataExtraKeyTruncated] = kept
	} else {
		delete(c.Metadata.Extra, MetadataExtraKeyTruncated)
	}
	return &c
}

// The field prefixes of the records the limiter keeps or drops.
const (
	recordFieldSubjects = "subjects"
	recordFieldTarget   = "target"
	recordFieldSource   = "source"
)

func isSourceRecord(r truncation) bool { return recordOf(r, recordFieldSource) }

// recordOf reports whether r records a value of the field prefix or of one
// of its subfields. A drop-summary record's field is the prefix itself.
func recordOf(r truncation, prefix string) bool {
	return r.Field == prefix || strings.HasPrefix(r.Field, prefix+".")
}

// Close writes the summary of every open window, then stops the limiter's
// goroutine. A refusal given to the limiter after Close is not written and
// is counted with recorded=false. Close always returns nil, and calling it
// again does nothing. A LogEvents call that was admitted before Close may
// still be writing its events when Close returns.
func (l *RefusalLimiter) Close() error {
	l.closeOnce.Do(func() {
		l.writeSummaries(l.closeAll())
		close(l.done)
		<-l.stopped
	})
	return nil
}

// closeAll marks the limiter closed and returns the summaries of every open
// window.
func (l *RefusalLimiter) closeAll() []*AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	now := l.now()
	var summaries []*AuditEvent
	for _, d := range l.deadlines {
		summaries = l.closeWindow(d, now, summaries)
	}
	l.deadlines = nil
	return summaries
}

// admit reports whether a refusal set of lines events is written, updates
// the windows, and returns the summaries of the windows it closed, for the
// caller to write before the set.
func (l *RefusalLimiter) admit(first *AuditEvent, anonymous bool, lines int) (bool, []*AuditEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false, nil
	}
	now := l.now()
	// Close any window that has expired but whose timer has not fired yet,
	// so a refusal is never counted in a window that already closed.
	summaries := l.closeExpired(now)

	if anonymous {
		return l.admitAnonymous(first.Type, lines, now), summaries
	}
	key := *first.refusal
	if w, ok := l.keys[key]; ok {
		w.count++
		return false, summaries
	}
	if len(l.keys) >= MaxRefusalKeys {
		return true, summaries
	}
	l.keys[key] = &refusalWindow{summary: summaryTemplate(first), count: 1}
	l.schedule(windowDeadline{at: now.Add(RefusalWindow), key: key})
	return true, summaries
}

// admitAnonymous applies the anonymous budget. The caller holds l.mu.
func (l *RefusalLimiter) admitAnonymous(eventType string, lines int, now time.Time) bool {
	if l.anonymous == nil {
		l.anonymous = &anonymousWindow{byType: make(map[string]int64)}
		l.schedule(windowDeadline{at: now.Add(RefusalWindow), anonymous: true})
	}
	a := l.anonymous
	if a.lines+lines < AnonymousRefusalBudget {
		a.lines += lines
		return true
	}
	a.suppressed++
	if _, ok := a.byType[eventType]; !ok && len(a.byType) >= maxOverflowTypes {
		eventType = overflowOtherType
	}
	a.byType[eventType]++
	return false
}

// schedule records a new window's close. The caller holds l.mu.
func (l *RefusalLimiter) schedule(d windowDeadline) {
	l.deadlines = append(l.deadlines, d)
	if len(l.deadlines) == 1 {
		// The goroutine may be waiting with no timer set; wake it to set one.
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
}

// closeExpired closes every window whose close is at or before now, and
// returns their summaries. The caller holds l.mu.
func (l *RefusalLimiter) closeExpired(now time.Time) []*AuditEvent {
	var summaries []*AuditEvent
	for len(l.deadlines) > 0 && !now.Before(l.deadlines[0].at) {
		d := l.deadlines[0]
		l.deadlines[0] = windowDeadline{}
		l.deadlines = l.deadlines[1:]
		summaries = l.closeWindow(d, now, summaries)
	}
	if len(l.deadlines) == 0 {
		// Release the backing array a burst of windows grew.
		l.deadlines = nil
	}
	return summaries
}

// closeWindow frees a window's state and appends its summary, logged at
// now, to summaries, if it suppressed any refusal. The caller holds l.mu.
func (l *RefusalLimiter) closeWindow(d windowDeadline, now time.Time, summaries []*AuditEvent) []*AuditEvent {
	if d.anonymous {
		a := l.anonymous
		l.anonymous = nil
		if a != nil && a.suppressed > 0 {
			summaries = append(summaries, l.overflowSummary(a, now))
		}
		return summaries
	}
	w, ok := l.keys[d.key]
	delete(l.keys, d.key)
	if ok && w.count > 1 {
		summaries = append(summaries, l.keySummary(w, now))
	}
	return summaries
}

// writeSummaries logs summaries. A summary is not request scoped, so it is
// logged with a background context. The caller does not hold l.mu.
func (l *RefusalLimiter) writeSummaries(summaries []*AuditEvent) {
	for _, e := range summaries {
		e.LogTo(context.Background(), l.logger, LevelAudit)
	}
}

// run writes each summary when its window closes, until Close.
func (l *RefusalLimiter) run() {
	defer close(l.stopped)
	timer := time.NewTimer(RefusalWindow)
	timer.Stop()
	for {
		l.mu.Lock()
		pending := len(l.deadlines) > 0
		var next time.Time
		if pending {
			next = l.deadlines[0].at
		}
		l.mu.Unlock()
		if pending {
			timer.Reset(time.Until(next))
		}

		select {
		case <-l.done:
			timer.Stop()
			return
		case <-l.wake:
		case <-timer.C:
			l.mu.Lock()
			summaries := l.closeExpired(time.Now())
			l.mu.Unlock()
			l.writeSummaries(summaries)
		}
	}
}

// summaryTemplate returns the parts of a key's summary that come from its
// first refusal: the type, outcome, actor, target and reason, and the
// records of the actor and target values the builder cut. It holds no
// request-scoped value, such as the request id, the cause or the payload.
func summaryTemplate(first *AuditEvent) *AuditEvent {
	extra := make(map[string]any)
	if reason, ok := first.Metadata.Extra[MetadataExtraKeyReason]; ok {
		extra[MetadataExtraKeyReason] = reason
	}
	if records, ok := first.Metadata.Extra[MetadataExtraKeyTruncated].([]truncation); ok {
		var kept []truncation
		for _, r := range records {
			if recordOf(r, recordFieldSubjects) || recordOf(r, recordFieldTarget) {
				kept = append(kept, r)
			}
		}
		if len(kept) > 0 {
			extra[MetadataExtraKeyTruncated] = kept
		}
	}
	return &AuditEvent{
		Metadata: EventMetadata{Extra: extra},
		Type:     first.Type,
		Outcome:  first.Outcome,
		Subjects: maps.Clone(first.Subjects),
		Target:   maps.Clone(first.Target),
	}
}

// keySummary returns the summary of an authenticated key's window.
func (l *RefusalLimiter) keySummary(w *refusalWindow, now time.Time) *AuditEvent {
	e := w.summary
	e.Metadata.AuditID = uuid.New().String()
	e.Metadata.Extra[MetadataExtraKeySchemaVersion] = SchemaVersion
	e.Metadata.Extra[MetadataExtraKeySuppressed] = w.count - 1
	e.LoggedAt = now.UTC()
	e.Source = l.source
	e.Component = l.component
	return e
}

// overflowSummary returns the summary of the anonymous events the budget
// suppressed. Its actor is anonymous with no issuer, since the events it
// stands for had many.
func (l *RefusalLimiter) overflowSummary(a *anonymousWindow, now time.Time) *AuditEvent {
	return &AuditEvent{
		Metadata: EventMetadata{
			AuditID: uuid.New().String(),
			Extra: map[string]any{
				MetadataExtraKeySchemaVersion:    SchemaVersion,
				MetadataExtraKeySuppressed:       a.suppressed,
				MetadataExtraKeySuppressedByType: a.byType,
			},
		},
		Type:      RefusalOverflowEventType,
		LoggedAt:  now.UTC(),
		Source:    l.source,
		Outcome:   OutcomeDenied,
		Subjects:  map[string]string{SubjectKeyPrincipalKind: string(PrincipalKindAnonymous)},
		Component: l.component,
	}
}
