// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package jwtpeek

import (
	"math"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuoteUntrusted(t *testing.T) {
	t.Parallel()
	const suffix = "...(truncated)"
	for _, tt := range []struct {
		name, input, want string
	}{
		{name: "short", input: "abc", want: `"abc"`},
		{name: "control characters", input: "a\nb\r", want: `"a\nb\r"`},
		{name: "exactly at limit", input: strings.Repeat("a", maxQuoted), want: `"` + strings.Repeat("a", maxQuoted) + `"`},
		{name: "over limit", input: strings.Repeat("a", maxQuoted+1), want: `"` + strings.Repeat("a", maxQuoted) + `"` + suffix},
		// "é" is two bytes, so byte 64 falls inside the rune after 63 ASCII bytes.
		{name: "cut at rune boundary", input: strings.Repeat("a", maxQuoted-1) + "é",
			want: `"` + strings.Repeat("a", maxQuoted-1) + `"` + suffix},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := QuoteUntrusted(tt.input)
			assert.Equal(t, tt.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}
}

func TestSplitCompact(t *testing.T) {
	t.Parallel()
	const limit = 5
	for _, tt := range []struct {
		name, token, header, payload string
		wantErr                      bool
	}{
		{name: "at limit", token: "a.b.c", header: "a", payload: "b"},
		{name: "empty segments left to decoder", token: ".."},
		{name: "empty token", wantErr: true},
		{name: "over limit", token: "aa.b.c", wantErr: true},
		{name: "two segments", token: "a.b", wantErr: true},
		{name: "four segments", token: "a.b..", wantErr: true},
		{name: "CR in header", token: "a\r.b.", wantErr: true},
		{name: "LF in payload", token: "a.b\n.", wantErr: true},
		{name: "CRLF in signature", token: ".\r\n.", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			header, payload, err := SplitCompact(tt.token, limit)
			if tt.wantErr {
				require.Error(t, err)
				if tt.token != "" {
					assert.NotContains(t, err.Error(), tt.token)
				}
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.header, header)
			assert.Equal(t, tt.payload, payload)
		})
	}
}

func TestDecodeStrictSegment(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, encoded, raw string
		wantErr, jwtShaped bool
	}{
		{name: "object", encoded: "e30", raw: "{}"},
		{name: "nonzero trailing bits", encoded: "e31", wantErr: true},
		{name: "padding", encoded: "e30=", wantErr: true},
		{name: "CR in segment", encoded: "e\r30", wantErr: true},
		{name: "LF in segment", encoded: "e\n30", wantErr: true},
		{name: "not JSON", encoded: "eA", wantErr: true},
		{name: "repeated name", encoded: "eyJ4IjoxLCJ4IjoyfQ", wantErr: true, jwtShaped: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw, jwtShaped, err := DecodeStrictSegment(tt.encoded)
			if tt.wantErr {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), tt.encoded)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.raw, string(raw))
			assert.Equal(t, tt.jwtShaped, jwtShaped)
		})
	}
}

func TestDecodeObject(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, raw string
		wantErr   bool
	}{
		{name: "empty object", raw: "{}"},
		{name: "object with case-sensitive keys", raw: `{"A":1,"a":2}`},
		{name: "null", raw: "null", wantErr: true},
		{name: "array", raw: "[]", wantErr: true},
		{name: "string", raw: `"private-value"`, wantErr: true},
		{name: "malformed", raw: `{"private-value"`, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			obj, err := DecodeObject([]byte(tt.raw))
			if tt.wantErr {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "private-value")
				assert.Nil(t, obj)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, obj)
			if len(obj) != 0 {
				assert.JSONEq(t, "1", string(obj["A"]))
				assert.JSONEq(t, "2", string(obj["a"]))
			}
		})
	}
}

func TestCheckStrictJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		input         string
		wantErr       bool
		wantJWTShaped bool
	}{
		{
			name:  "valid object",
			input: `{"sub":"a","iss":"https://idp"}`,
		},
		{
			name:  "trailing whitespace is valid",
			input: "{\"sub\":\"a\"}\n \t",
		},
		{
			name:  "lowercase and uppercase names are distinct",
			input: `{"sub":"a","SUB":"b"}`,
		},
		{
			name:          "repeated top-level name",
			input:         `{"sub":"a","sub":"b"}`,
			wantErr:       true,
			wantJWTShaped: true,
		},
		{
			name:          "repeated nested name",
			input:         `{"act":{"sub":"a","sub":"b"}}`,
			wantErr:       true,
			wantJWTShaped: true,
		},
		{
			name:          "repeated name inside an array",
			input:         `{"a":[{"x":1,"x":2}]}`,
			wantErr:       true,
			wantJWTShaped: true,
		},
		{
			name:          "raw invalid UTF-8 in a string",
			input:         "{\"sub\":\"\xff\"}",
			wantErr:       true,
			wantJWTShaped: true,
		},
		{
			name:          "lone surrogate escape",
			input:         `{"sub":"\ud800"}`,
			wantErr:       true,
			wantJWTShaped: true,
		},
		{
			name:          "trailing data after the value",
			input:         `{"sub":"a"} x`,
			wantErr:       true,
			wantJWTShaped: false,
		},
		{
			name:          "not JSON",
			input:         `good`,
			wantErr:       true,
			wantJWTShaped: false,
		},
		{
			name:          "repeated name containing an escaped newline",
			input:         `{"a\nb":1,"a\nb":2}`,
			wantErr:       true,
			wantJWTShaped: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			jwtShaped, err := CheckStrictJSON([]byte(tt.input))
			assert.Equal(t, tt.wantJWTShaped, jwtShaped, "jwtShaped")
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, r := range err.Error() {
				assert.False(t, unicode.IsControl(r), "error contains control character %q: %q", r, err.Error())
			}
		})
	}
}

func TestNumericDate(t *testing.T) {
	t.Parallel()

	// The upper Unix-second limit also needs room for time.Time's epoch offset.
	// The limit rounds down to the last representable float64 that fits.
	const lastInRange = float64(math.MaxInt64 - 62135596800)
	for _, tt := range []struct {
		name    string
		secs    float64
		want    bool
		seconds int64
		nanos   int
	}{
		{name: "whole seconds", secs: 123, want: true, seconds: 123},
		{name: "positive fraction", secs: 123.125, want: true, seconds: 123, nanos: 125_000_000},
		{name: "negative fraction", secs: -0.25, want: true, seconds: -1, nanos: 750_000_000},
		{name: "sub-nanosecond fraction truncates", secs: 0x1p-32, want: true},
		{name: "minimum Unix second", secs: -0x1p63, want: true, seconds: math.MinInt64},
		{name: "below minimum Unix second", secs: math.Nextafter(-0x1p63, math.Inf(-1))},
		{name: "last float within internal bound", secs: lastInRange, want: true, seconds: int64(lastInRange)},
		{name: "first float above internal bound", secs: math.Nextafter(lastInRange, math.Inf(1))},
		{name: "outside internal bound but within int64", secs: math.Nextafter(0x1p63, 0)},
		{name: "rounded int64 maximum", secs: 0x1p63},
		{name: "one e twenty", secs: 1e20},
		{name: "NaN", secs: math.NaN()},
		{name: "positive infinity", secs: math.Inf(1)},
		{name: "negative infinity", secs: math.Inf(-1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := NumericDate(tt.secs)
			require.Equal(t, tt.want, ok)
			if !tt.want {
				require.Equal(t, time.Time{}, got)
				return
			}
			require.Equal(t, tt.seconds, got.Unix())
			require.Equal(t, tt.nanos, got.Nanosecond())
			require.Same(t, time.UTC, got.Location())
		})
	}
}
