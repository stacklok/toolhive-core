// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

// This file holds the helpers that cut values to their caps, measure them in
// encoded bytes, and record each cut or dropped value.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// truncation records one value the builder cut or dropped.
//
// A record of a cut value carries the SHA-256 digest of the full value. A
// record of a dropped value has no digest, because the value appears nowhere
// else in the trail and an unsalted digest of a short value, such as a token
// or an email address, can be reversed offline by guessing.
//
// A summary record, which stands for keys dropped past the first
// maxDropRecords of one source, has the source as its field, the number of
// keys it stands for in Count, and the length and digest of their sorted
// names joined by newlines. It digests the key names, not their values.
type truncation struct {
	Field   string `json:"field"`
	Length  int    `json:"length"`
	SHA256  string `json:"sha256,omitempty"`
	Dropped bool   `json:"dropped,omitempty"`
	Count   int    `json:"count,omitempty"`
}

// maxDropRecords caps the individual records for keys dropped from one
// source, so the records cannot grow the event without bound.
const maxDropRecords = 4

// dropRecorder records the keys dropped from one source: the first
// maxDropRecords individually, then one summary record for the rest.
type dropRecorder struct {
	prefix  string
	records *[]truncation
	n       int
	rest    []string
}

func (d *dropRecorder) drop(key, value string) {
	if d.n < maxDropRecords {
		*d.records = append(*d.records, newDrop(d.prefix+"."+capString(key, maxExtraKeyBytes), value))
		d.n++
		return
	}
	d.rest = append(d.rest, key)
}

// flush adds the summary record, if any keys are left over. Keys are
// dropped in sorted order, so the summary is deterministic.
func (d *dropRecorder) flush() {
	if len(d.rest) == 0 {
		return
	}
	summary := newTruncation(d.prefix, strings.Join(d.rest, "\n"), true)
	summary.Count = len(d.rest)
	*d.records = append(*d.records, summary)
}

// newDrop returns the record of a dropped value: its field and length only.
func newDrop(field, full string) truncation {
	return truncation{Field: capString(field, MaxActorStringBytes), Length: len(full), Dropped: true}
}

func newTruncation(field, full string, dropped bool) truncation {
	sum := sha256.Sum256([]byte(full))
	return truncation{
		Field:   capString(field, MaxActorStringBytes),
		Length:  len(full),
		SHA256:  hex.EncodeToString(sum[:]),
		Dropped: dropped,
	}
}

// capString returns s cut to at most n bytes at a UTF-8 rune boundary.
func capString(s string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// capValue returns value cut at a rune boundary so that its JSON encoding
// takes at most MaxActorStringBytes, appending a truncation record for field
// when it was cut. Measuring the encoding, not the raw bytes, keeps a value
// of control characters or invalid UTF-8 from taking six times its cap on
// the line.
func capValue(field, value string, records *[]truncation) string {
	return capRecorded(field, value, MaxActorStringBytes, records)
}

// capRecorded returns value cut at a rune boundary so that its JSON encoding
// takes at most limit bytes, appending a truncation record for field when it
// was cut.
func capRecorded(field, value string, limit int, records *[]truncation) string {
	cut := capEncoded(value, limit)
	if len(cut) < len(value) {
		*records = append(*records, newTruncation(field, value, false))
	}
	return cut
}

// boundedExtra bounds a map of keys written under prefix, such as
// metadata.extra. Reserved keys are dropped silently. Keys are then taken in
// sorted order: a key longer than maxExtraKeyBytes, a value that cannot be
// encoded, a key past the first maxExtraKeys, or a key whose bytes would take
// the source past budget is dropped. Each kept string value is capped at
// MaxActorStringBytes; a composite value is kept whole, as a snapshot of its
// JSON encoding, or dropped when it does not fit the budget.
func boundedExtra(
	prefix string, reserved map[string]struct{}, budget int, extra map[string]any,
) (map[string]any, []truncation) {
	var records []truncation
	keys := make([]string, 0, len(extra))
	for k := range extra {
		if _, isReserved := reserved[k]; !isReserved && k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	sort.Strings(keys)
	out := make(map[string]any, min(len(keys), maxExtraKeys))
	drops := dropRecorder{prefix: prefix, records: &records}
	used := 0
	for _, k := range keys {
		v := extra[k]
		enc, encodable := encodeExtraValue(v)
		if len(out) >= maxExtraKeys || len(k) > maxExtraKeyBytes || !encodable {
			drops.drop(k, enc)
			continue
		}
		value, cost, cut := boundValue(v, enc)
		cost += encodedLen(k)
		if used+cost > budget {
			drops.drop(k, enc)
			continue
		}
		used += cost
		out[k] = value
		if cut {
			records = append(records, newTruncation(prefix+"."+k, enc, false))
		}
	}
	drops.flush()
	return out, records
}

// boundValue returns v as it is written, the bytes it takes once encoded
// (JSON escapes counted in full), and whether it was cut. enc is v's encoding
// from encodeExtraValue. A string is capped so that its encoding takes at
// most MaxActorStringBytes. A composite value, such as a map or slice, is
// never cut, since a cut encoding is no longer the value: it is kept whole,
// as a copy of its encoding so a later change by the caller cannot alter
// the logged event, and the budget decides whether it fits.
func boundValue(v any, enc string) (any, int, bool) {
	switch tv := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return v, len(enc), false
	case string:
		cut := capEncoded(tv, MaxActorStringBytes)
		return cut, encodedLen(cut), len(cut) < len(tv)
	default:
		return json.RawMessage(enc), len(enc), false
	}
}

// encodeExtraValue returns v itself when it is a string and its JSON
// encoding otherwise. It reports false when v cannot be encoded.
func encodeExtraValue(v any) (string, bool) {
	if s, ok := v.(string); ok {
		return s, true
	}
	enc, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(enc), true
}

// runeEncodedLen returns an upper bound on the bytes a rune takes inside a
// JSON string.
func runeEncodedLen(r rune, size int) int {
	switch {
	case r == utf8.RuneError && size == 1:
		return 6 // invalid byte, rendered as \ufffd
	case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20, r == '<', r == '>', r == '&', r == '\u2028', r == '\u2029':
		return 6
	default:
		return size
	}
}

// encodedLen returns an upper bound on the bytes s takes inside a JSON string.
func encodedLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		n += runeEncodedLen(r, size)
		i += size
	}
	return n
}

// capEncoded returns the longest prefix of s, cut at a rune boundary, whose
// JSON string encoding takes at most n bytes.
func capEncoded(s string, n int) string {
	used := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		used += runeEncodedLen(r, size)
		if used > n {
			return s[:i]
		}
		i += size
	}
	return s
}

// sortTruncations orders truncation records by field name, so an event's
// records do not depend on map iteration order.
func sortTruncations(records []truncation) {
	slices.SortFunc(records, func(a, b truncation) int { return strings.Compare(a.Field, b.Field) })
}
