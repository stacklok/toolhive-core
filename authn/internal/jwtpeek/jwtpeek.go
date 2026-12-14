// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package jwtpeek checks unverified JWT segments without trusting their contents.
package jwtpeek

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxQuoted = 64

// QuoteUntrusted truncates input to at most 64 bytes at a rune boundary and
// quotes it so control characters cannot forge log lines.
func QuoteUntrusted(s string) string {
	if len(s) <= maxQuoted {
		return strconv.Quote(s)
	}
	cut := maxQuoted
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.Quote(s[:cut]) + "...(truncated)"
}

// SplitCompact returns the encoded header and payload of a non-empty token at
// most maxLen bytes long with exactly three segments and no line breaks. It
// does not validate the contents of those segments or verify the signature.
func SplitCompact(token string, maxLen int) (hdrB64, payB64 string, err error) {
	if token == "" {
		return "", "", errors.New("empty token")
	}
	if len(token) > maxLen {
		return "", "", fmt.Errorf("token length %d exceeds %d byte limit", len(token), maxLen)
	}
	// Go's base64 decoder ignores CR and LF even in Strict mode; RFC 7515
	// compact serialization forbids them in any segment.
	if strings.ContainsAny(token, "\r\n") {
		return "", "", errors.New("token contains line break")
	}
	if n := strings.Count(token, ".") + 1; n != 3 {
		return "", "", fmt.Errorf("token contains an invalid number of segments: %d", n)
	}
	hdrB64, rest, _ := strings.Cut(token, ".")
	payB64, _, _ = strings.Cut(rest, ".")
	return hdrB64, payB64, nil
}

// DecodeStrictSegment decodes an unpadded base64url segment with strict trailing
// bits and checks its JSON. On failure, jwtShaped has the meaning described by
// [CheckStrictJSON] and is false if base64 decoding failed.
func DecodeStrictSegment(b64 string) (raw []byte, jwtShaped bool, err error) {
	if strings.ContainsAny(b64, "\r\n") {
		return nil, false, errors.New("invalid base64url: contains line break")
	}
	raw, err = base64.RawURLEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, false, fmt.Errorf("invalid base64url: %w", err)
	}
	if jwtShaped, err := CheckStrictJSON(raw); err != nil {
		return nil, jwtShaped, err
	}
	return raw, false, nil
}

// CheckStrictJSON checks that seg is exactly one JSON value under the strict
// jsontext decoder, rejecting duplicate names at any depth, invalid UTF-8,
// lone surrogate escapes, and trailing data other than whitespace.
//
// On success it returns (false, nil). On failure, jwtShaped reports whether
// encoding/json accepts seg while the strict decoder refuses it. Error text
// does not contain input bytes or decoder details taken from the input.
func CheckStrictJSON(seg []byte) (jwtShaped bool, err error) {
	dec := jsontext.NewDecoder(bytes.NewReader(seg))
	if _, err := dec.ReadValue(); err != nil {
		return json.Valid(seg), errors.New("invalid JSON")
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return json.Valid(seg), errors.New("trailing data after JSON value")
	}
	return false, nil
}

// DecodeObject decodes a JSON object with exact member names and rejects null.
// Use [CheckStrictJSON] first for strict validation of untrusted input.
func DecodeObject(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, errors.New("JSON value is not an object")
	}
	return m, nil
}

// NumericDate converts a JWT NumericDate to a UTC time, keeping fractional
// seconds to the nanosecond precision a float64 holds. NaN, infinities, and
// values outside the range of time.Time return the zero time and false.
func NumericDate(secs float64) (time.Time, bool) {
	whole, frac := math.Modf(secs)
	// MaxInt64 rounds up to 2^63 as a float64, so the upper bound is exclusive.
	if math.IsNaN(whole) || whole < -0x1p63 || whole >= 0x1p63 {
		return time.Time{}, false
	}
	// time.Time stores seconds from year 1 rather than the Unix epoch.
	const unixOffset = 62135596800
	if int64(whole) > math.MaxInt64-unixOffset {
		return time.Time{}, false
	}
	return time.Unix(int64(whole), int64(frac*1e9)).UTC(), true
}
