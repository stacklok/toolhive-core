// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// measureTime is the record time used to measure a line. slog renders the
// record time with the local offset, so a time with a non-zero offset and
// sub-second digits gives the longest rendering.
var measureTime = time.Date(2000, 12, 31, 23, 59, 59, 999999999, time.FixedZone("", -(9*3600+30*60)))

// partPlaceholder stands in for part and parts while events are measured,
// before the number of parts is known. It is at least as wide as any real
// value.
const partPlaceholder = 9999999

// lineSize returns the size of the line the audit handler middleware writes
// for e, trailing newline included, measured with the middleware's own
// renderer.
func lineSize(e *AuditEvent) int {
	r := slog.NewRecord(measureTime, LevelAudit, auditEventMessage, 0)
	r.AddAttrs(e.logAttrs()...)
	line, err := renderAuditLine(context.Background(), r)
	if err != nil {
		return math.MaxInt
	}
	return len(line)
}

type itemKind int

const (
	itemChange itemKind = iota
	itemAdded
	itemRemoved
	itemHop
)

// item is one list entry that can move to a continuation event: a whole
// change, one member id of a membership change, or one delegation hop.
type item struct {
	kind itemKind
	// change is the index of the change in the caller's list.
	change int
	// ch is the change, for itemChange.
	ch Change
	// id is the member id, for itemAdded and itemRemoved.
	id string
	// hop is the delegation hop, for itemHop, and hopIndex its index in the
	// caller's chain.
	hop      DelegatedActor
	hopIndex int
	// records lists the cuts made to this item.
	records []truncation
}

// plan holds everything needed to build the events for one NewEvent call.
type plan struct {
	eventType string
	outcome   string
	component string
	loggedAt  time.Time
	source    EventSource
	subjects  map[string]string
	reason    string
	requestID string
	// openEndpoint is set by [WithOpenEndpoint]; every event carries the
	// mark.
	openEndpoint bool

	targetType  string
	targetID    string
	targetExtra map[string]string
	// common lists the cuts to values every event repeats.
	common []truncation

	// auditID is the first event's audit id; noSplit refuses a split.
	auditID string
	noSplit bool

	// First-event-only values.
	cause      string
	extra      map[string]any
	targetName string
	payload    json.RawMessage
	first      []truncation

	// chain carries the delegation chain's flags; its hops are items.
	chain        *DelegationChain
	changeFields []string
	items        []item
}

func (b *EventBuilder) newPlan(
	ctx context.Context,
	actor Actor,
	eventType string,
	target Target,
	outcome string,
	in *eventInput,
) *plan {
	p := &plan{
		eventType:    eventType,
		outcome:      outcome,
		component:    b.component,
		loggedAt:     time.Now().UTC(),
		source:       b.source,
		reason:       in.reason,
		openEndpoint: in.openEndpoint,
		targetType:   target.Type,
		targetName:   target.Name,
		cause:        in.cause,
		payload:      snapshotPayload(in.payload),
		auditID:      in.auditID,
		noSplit:      in.noSplit,
	}
	if p.auditID == "" {
		p.auditID = uuid.New().String()
	}
	if !in.occurredAt.IsZero() {
		p.loggedAt = in.occurredAt.UTC()
	}
	if in.source != nil {
		p.source = *in.source
	}
	p.requestID, _ = RequestIDFromContext(ctx)
	p.subjects, p.common = b.subjects(ctx, actor)
	p.targetID = capValue("target.id", target.ID, &p.common)
	p.targetExtra, p.common = boundedTargetExtra(target.Extra, p.common)
	p.source.Type = capValue("source.type", p.source.Type, &p.common)
	p.source.Value = capValue("source.value", p.source.Value, &p.common)
	var sourceRecords []truncation
	p.source.Extra, sourceRecords = boundedExtra("source.extra", nil, sourceExtraBudgetBytes, p.source.Extra)
	p.common = append(p.common, sourceRecords...)
	sortTruncations(p.common)
	p.extra, p.first = boundedExtra("metadata.extra", reservedExtraKeys, componentBudgetBytes, in.extra)
	sortTruncations(p.first)

	p.changeFields, p.items = changeItems(in.changes)
	if !in.chain.IsZero() {
		p.chain = &DelegationChain{
			Truncated:       in.chain.Truncated,
			Omitted:         in.chain.Omitted,
			Malformed:       in.chain.Malformed,
			MalformedReason: in.chain.MalformedReason,
		}
		p.items = append(p.items, hopItems(in.chain.Chain)...)
	}
	return p
}

// reservedTargetKeys are the target keys a target extra key cannot replace.
var reservedTargetKeys = map[string]struct{}{TargetKeyType: {}, TargetKeyID: {}, TargetKeyName: {}}

// boundedTargetExtra bounds the target's extra keys like the other sources,
// appending its records to records.
func boundedTargetExtra(extra map[string]string, records []truncation) (map[string]string, []truncation) {
	if len(extra) == 0 {
		return nil, records
	}
	values := make(map[string]any, len(extra))
	for k, v := range extra {
		values[k] = v
	}
	kept, targetRecords := boundedExtra("target", reservedTargetKeys, targetExtraBudgetBytes, values)
	out := make(map[string]string, len(kept))
	for k, v := range kept {
		out[k] = v.(string) // string in, string out
	}
	return out, append(records, targetRecords...)
}

// snapshotPayload returns a copy of payload, so a later change to the
// caller's buffer cannot alter the event after it was measured. A payload
// that is not valid JSON, such as a form-encoded body, is kept as a JSON
// string; written raw it would make the line fail to encode and be lost.
func snapshotPayload(payload json.RawMessage) json.RawMessage {
	if payload == nil {
		return nil
	}
	if !json.Valid(payload) {
		return jsonString(string(payload))
	}
	return append(json.RawMessage(nil), payload...)
}

// changeItems returns each change's field name, capped like an actor string,
// and the list entries the changes expand to: one per value or secret
// change, and one per member id of a membership change. A field name's cut
// record travels with its change, or with the first member id of a
// membership change.
func changeItems(changes []Change) ([]string, []item) {
	fields := make([]string, len(changes))
	var items []item
	for i, c := range changes {
		var records []truncation
		c.field = capValue("changes.field", c.field, &records)
		fields[i] = c.field
		if c.kind != changeKindMembers || len(c.added)+len(c.removed) == 0 {
			items = append(items, item{kind: itemChange, change: i, ch: c, records: records})
			continue
		}
		for _, id := range c.added {
			items = append(items, item{kind: itemAdded, change: i, id: id, records: records})
			records = nil
		}
		for _, id := range c.removed {
			items = append(items, item{kind: itemRemoved, change: i, id: id, records: records})
			records = nil
		}
	}
	return fields, items
}

// hopItems returns one list entry per delegation hop, with the hop's issuer
// and subject capped like actor strings.
func hopItems(hops []DelegatedActor) []item {
	items := make([]item, len(hops))
	for i, hop := range hops {
		it := item{kind: itemHop, hop: hop, hopIndex: i}
		field := "delegation.chain[" + strconv.Itoa(i) + "]."
		it.hop.Issuer = capValue(field+"iss", hop.Issuer, &it.records)
		it.hop.Subject = capValue(field+"sub", hop.Subject, &it.records)
		items[i] = it
	}
	return items
}

// event assembles one event. first selects the first event, which alone
// carries the component extra, the payload and the target name. parts is 0
// when the call returns a single event.
func (p *plan) event(auditID, cause string, first bool, items []item, part, parts int) *AuditEvent {
	subjects := make(map[string]string, len(p.subjects))
	for k, v := range p.subjects {
		subjects[k] = v
	}
	target := make(map[string]string, len(p.targetExtra)+3)
	for k, v := range p.targetExtra {
		target[k] = v
	}
	target[TargetKeyType], target[TargetKeyID] = p.targetType, p.targetID

	extra := p.baseExtra(first, cause, part, parts)
	records := append([]truncation(nil), p.common...)
	if first {
		if p.targetName != "" {
			target[TargetKeyName] = p.targetName
		}
		records = append(records, p.first...)
	}

	changes, hops, hopOffset := p.lists(items)
	if len(changes) > 0 {
		extra[MetadataExtraKeyChanges] = changes
	}
	if len(hops) > 0 && parts > 0 {
		extra[MetadataExtraKeyHopOffset] = hopOffset
	}
	for _, it := range items {
		records = append(records, it.records...)
	}
	if len(records) > 0 {
		extra[MetadataExtraKeyTruncated] = records
	}

	e := &AuditEvent{
		Metadata:  EventMetadata{AuditID: auditID, Extra: extra},
		Type:      p.eventType,
		LoggedAt:  p.loggedAt,
		Source:    p.source,
		Outcome:   p.outcome,
		Subjects:  subjects,
		Component: p.component,
		Target:    target,

		openEndpoint: p.openEndpoint,
	}
	if first && p.payload != nil {
		payload := p.payload
		e.Data = &payload
	}
	if p.chain != nil && (first || len(hops) > 0) {
		chain := *p.chain
		chain.Chain = hops
		e.WithDelegationChain(&chain)
	}
	return e
}

// baseExtra returns the metadata.extra keys of one event, before its lists
// and truncation records are added.
func (p *plan) baseExtra(first bool, cause string, part, parts int) map[string]any {
	extra := make(map[string]any)
	if first {
		for k, v := range p.extra {
			extra[k] = v
		}
	}
	extra[MetadataExtraKeySchemaVersion] = SchemaVersion
	if p.reason != "" {
		extra[MetadataExtraKeyReason] = p.reason
	}
	if p.openEndpoint {
		extra[MetadataExtraKeyOpenEndpoint] = true
	}
	if p.requestID != "" {
		extra[MetadataExtraKeyRequestID] = p.requestID
	}
	if cause != "" {
		extra[MetadataExtraKeyCause] = cause
	}
	if parts > 0 {
		extra[MetadataExtraKeyPart] = part
		extra[MetadataExtraKeyParts] = parts
	}
	return extra
}

// lists rebuilds the change list and delegation hops from items, keeping
// their order and grouping member ids under their membership change. It
// also returns the index in the caller's chain of the first hop.
func (p *plan) lists(items []item) ([]Change, []DelegatedActor, int) {
	var changes []Change
	var hops []DelegatedActor
	hopOffset := 0
	members := make(map[int]int)
	for _, it := range items {
		switch it.kind {
		case itemChange:
			changes = append(changes, it.ch)
		case itemAdded, itemRemoved:
			pos, ok := members[it.change]
			if !ok {
				changes = append(changes, Change{kind: changeKindMembers, field: p.changeFields[it.change]})
				pos = len(changes) - 1
				members[it.change] = pos
			}
			if it.kind == itemAdded {
				changes[pos].added = append(changes[pos].added, it.id)
			} else {
				changes[pos].removed = append(changes[pos].removed, it.id)
			}
		case itemHop:
			if len(hops) == 0 {
				hopOffset = it.hopIndex
			}
			hops = append(hops, it.hop)
		}
	}
	return changes, hops, hopOffset
}

// build returns the events for the plan: one event when everything fits in
// targetLineBytes, and otherwise the first event and its continuations. It
// reports false when the plan refuses a split and one event does not fit in
// MaxLineBytes.
func (p *plan) build() ([]*AuditEvent, bool) {
	firstID := p.auditID
	single := func() *AuditEvent { return p.event(firstID, p.cause, true, p.items, 0, 0) }

	if e := single(); lineSize(e) <= targetLineBytes {
		return []*AuditEvent{e}, true
	}

	// The event is too large. First make the first event fit without any
	// list entries, by cutting the payload and then the target name. Lists
	// are split, never cut, so they are left out of this measurement.
	placeholder := 0
	if len(p.items) > 0 && !p.noSplit {
		placeholder = partPlaceholder
	}
	p.fitHead(firstID, placeholder)
	if p.noSplit {
		return p.buildOne(firstID)
	}
	if e := single(); len(p.items) == 0 || lineSize(e) <= targetLineBytes {
		return []*AuditEvent{e}, true
	}
	return p.split(firstID), true
}

// buildOne returns the plan as one event, or reports false when that event
// is over MaxLineBytes. While the event is over targetLineBytes, its list
// values are cut as a continuation's are: those over maxFieldValueBytes to
// it, then those over half that to half, and so on down to
// minFieldValueBytes.
func (p *plan) buildOne(firstID string) ([]*AuditEvent, bool) {
	e := p.event(firstID, p.cause, true, p.items, 0, 0)
	for limit := maxFieldValueBytes; limit >= minFieldValueBytes && len(p.items) > 0; limit /= 2 {
		if lineSize(e) <= targetLineBytes {
			break
		}
		e = p.event(firstID, p.cause, true, p.cutItems(limit), 0, 0)
	}
	if lineSize(e) > MaxLineBytes {
		return nil, false
	}
	return []*AuditEvent{e}, true
}

// cutItems returns the list entries with each value over limit cut.
func (p *plan) cutItems(limit int) []item {
	cut := make([]item, len(p.items))
	for i, it := range p.items {
		cut[i] = p.cutItem(it, limit)
	}
	return cut
}

// split returns the first event and its continuations, or one best-effort
// event when no split brings every line within the limit.
func (p *plan) split(firstID string) []*AuditEvent {
	groups, ok := p.pack(firstID)
	switch {
	case !ok:
		// The fields every event repeats leave no room for some entry, so
		// no split brings every line under the limit. Splitting would only
		// repeat those fields once per entry: return one event, best effort,
		// with every entry kept and each value over 4 KiB cut.
		return []*AuditEvent{p.event(firstID, p.cause, true, p.cutItems(maxFieldValueBytes), 0, 0)}
	case len(groups) == 1:
		return []*AuditEvent{p.event(firstID, p.cause, true, groups[0], 0, 0)}
	}
	events := make([]*AuditEvent, len(groups))
	for i, g := range groups {
		if i == 0 {
			events[i] = p.event(firstID, p.cause, true, g, 1, len(groups))
			continue
		}
		events[i] = p.event(uuid.New().String(), firstID, false, g, i+1, len(groups))
	}
	return events
}

// fitHead cuts the payload, then the target name, until the first event
// without list entries fits in targetLineBytes, or, when the fields the
// builder never cuts leave less room than that, until both are empty. It
// cuts nothing when even an empty payload and target name would leave the
// line over MaxLineBytes, since cutting them would not help.
func (p *plan) fitHead(firstID string, placeholder int) {
	size := func() int {
		return lineSize(p.event(firstID, p.cause, true, nil, placeholder, placeholder))
	}
	s := size()
	if s <= targetLineBytes {
		return
	}
	// Measure the floor with both values emptied and their records added,
	// as cutting them would leave the event.
	payload, name, records := p.payload, p.targetName, p.first
	p.first = append([]truncation(nil), records...)
	if payload != nil {
		p.first = append(p.first, newTruncation("data", string(payload), false))
		p.payload = jsonString("")
	}
	if name != "" {
		p.first = append(p.first, newTruncation("target.name", name, false))
	}
	p.targetName = ""
	floor := size()
	p.payload, p.targetName, p.first = payload, name, records
	if floor > MaxLineBytes {
		return
	}

	if p.payload != nil {
		full := string(p.payload)
		p.first = append(p.first, newTruncation("data", full, false))
		s = cutUntilFits(full, s, size, func(v string) { p.payload = jsonString(v) })
	}
	if s > targetLineBytes && p.targetName != "" {
		p.first = append(p.first, newTruncation("target.name", p.targetName, false))
		cutUntilFits(p.targetName, s, size, func(v string) { p.targetName = v })
	}
}

// cutUntilFits cuts value at rune boundaries, by the overflow measured in
// encoded bytes, until size reports a fit or nothing is left. set stores
// each cut. It returns the final size.
func cutUntilFits(value string, s int, size func() int, set func(string)) int {
	for {
		value = capEncoded(value, encodedLen(value)-(s-targetLineBytes))
		set(value)
		s = size()
		if s <= targetLineBytes || value == "" {
			return s
		}
	}
}

// jsonString returns s encoded as a JSON string.
func jsonString(s string) json.RawMessage {
	enc, _ := json.Marshal(s) // a string always encodes
	return enc
}

// packState tracks what the event being filled already holds, so the size
// an item adds can be estimated without rendering the event.
type packState struct {
	items      []item
	size       int
	hasChanges bool
	hasHops    bool
	members    map[int]bool
}

// wrapperSlack covers the key, brackets and separators a list adds to an
// event the first time it appears there.
const wrapperSlack = 64

// estimate returns an upper bound on the bytes it adds to the event.
func (s *packState) estimate(p *plan, it item) int {
	n := 0
	switch it.kind {
	case itemChange:
		n = jsonLen(it.ch) + 1
		if !s.hasChanges {
			n += wrapperSlack
		}
	case itemAdded, itemRemoved:
		n = jsonLen(it.id) + 1
		if !s.members[it.change] {
			n += jsonLen(Change{kind: changeKindMembers, field: p.changeFields[it.change]}) + 1
			if !s.hasChanges {
				n += wrapperSlack
			}
		}
	case itemHop:
		n = jsonLen(it.hop) + 1
		if !s.hasHops {
			// The chain's flags, its wrapper, and metadata.extra.hop_offset.
			n += jsonLen(p.chain) + 2*wrapperSlack
		}
	}
	for _, r := range it.records {
		n += jsonLen(r) + 1
	}
	return n + wrapperSlack/2
}

// tryAdd adds it to the event when it fits, using the estimate when that
// suffices and rendering the event otherwise.
func (s *packState) tryAdd(p *plan, it item, measure func([]item) int) bool {
	est := s.estimate(p, it)
	if s.size+est <= targetLineBytes {
		s.add(it, est)
		return true
	}
	trial := append(append([]item(nil), s.items...), it)
	if m := measure(trial); m <= targetLineBytes {
		s.add(it, est)
		s.size = m
		return true
	}
	return false
}

func (s *packState) add(it item, estimate int) {
	s.items = append(s.items, it)
	s.size += estimate
	switch it.kind {
	case itemChange:
		s.hasChanges = true
	case itemAdded, itemRemoved:
		s.hasChanges = true
		s.members[it.change] = true
	case itemHop:
		s.hasHops = true
	}
}

func jsonLen(v any) int {
	enc, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(enc)
}

// pack distributes the list entries over the first event and as many
// continuation events as needed, each within targetLineBytes. An entry that
// does not fit beside the first event's head moves, whole, to a
// continuation when one can hold it. An entry that does not fit in an empty
// event of either kind has its values over maxFieldValueBytes cut, and, in
// a continuation, cut further when that is not enough. pack reports false
// when an entry does not fit even then in an empty continuation, because
// the fields every event repeats leave no room.
func (p *plan) pack(firstID string) ([][]item, bool) {
	var groups [][]item
	first := true
	measure := func(items []item) int {
		if first {
			return lineSize(p.event(firstID, p.cause, true, items, partPlaceholder, partPlaceholder))
		}
		return lineSize(p.event(firstID, firstID, false, items, partPlaceholder, partPlaceholder))
	}
	newState := func() *packState {
		return &packState{size: measure(nil), members: make(map[int]bool)}
	}
	state := newState()

	for i := 0; i < len(p.items); i++ {
		it := p.items[i]
		if state.tryAdd(p, it, measure) {
			continue
		}
		// An entry that fits whole in a continuation moves there rather
		// than being cut beside the first event's head.
		if len(state.items) == 0 && (!first || !p.fitsContinuation(firstID, it)) {
			if p.addCut(state, it, measure, first) {
				continue
			}
			if !first {
				return nil, false
			}
		}
		groups = append(groups, state.items)
		first = false
		state = newState()
		i-- // place the entry in the new continuation
	}
	return append(groups, state.items), true
}

// fitsContinuation reports whether it fits, uncut, in an otherwise empty
// continuation event.
func (p *plan) fitsContinuation(firstID string, it item) bool {
	e := p.event(firstID, firstID, false, []item{it}, partPlaceholder, partPlaceholder)
	return lineSize(e) <= targetLineBytes
}

// addCut adds it, with its long values cut, to the empty event state
// holds. Values over maxFieldValueBytes are cut to it; in a continuation,
// when the entry still does not fit, values over half that are cut to half
// that, and so on down to minFieldValueBytes, so that an entry of two long
// values fits beside every source at its cap. It reports whether the entry
// was added.
func (p *plan) addCut(state *packState, it item, measure func([]item) int, first bool) bool {
	for limit := maxFieldValueBytes; limit >= minFieldValueBytes; limit /= 2 {
		if state.tryAdd(p, p.cutItem(it, limit), measure) {
			return true
		}
		if first {
			return false
		}
	}
	return false
}

// cutItem cuts each value of a list entry whose JSON encoding is over limit
// to an encoding of at most limit. Shorter values, secret changes and
// delegation hops are never cut.
func (p *plan) cutItem(it item, limit int) item {
	it.records = append([]truncation(nil), it.records...)
	cut := func(field, value string) string {
		return capRecorded(field, value, limit, &it.records)
	}
	switch it.kind {
	case itemChange:
		if it.ch.kind != changeKindValue {
			return it
		}
		field := "changes." + it.ch.field + "."
		it.ch.before = cut(field+"before", it.ch.before)
		it.ch.after = cut(field+"after", it.ch.after)
	case itemAdded:
		it.id = cut("changes."+p.changeFields[it.change]+".added", it.id)
	case itemRemoved:
		it.id = cut("changes."+p.changeFields[it.change]+".removed", it.id)
	case itemHop:
		// Hop strings are already capped at MaxActorStringBytes.
	}
	return it
}
