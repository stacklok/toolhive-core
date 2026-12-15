// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCapString(t *testing.T) {
	t.Parallel()

	const abc = "abc"

	tests := []struct {
		name string
		in   string
		n    int
		want string
	}{
		{name: "short", in: abc, n: 5, want: abc},
		{name: "exact", in: abc, n: 3, want: abc},
		{name: "cut", in: "abcdef", n: 3, want: abc},
		{name: "rune boundary", in: "aé", n: 2, want: "a"},
		{name: "negative", in: abc, n: -1, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, capString(tt.in, tt.n))
		})
	}
}

func TestCapEncoded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		n    int
		want string
	}{
		{name: "plain", in: "xyzw", n: 3, want: "xyz"},
		{name: "fits", in: "xy", n: 2, want: "xy"},
		{name: "escaped quote", in: `a"b`, n: 2, want: "a"},
		{name: "html escaped", in: "<<", n: 6, want: "<"},
		{name: "control character", in: "\x01a", n: 5, want: ""},
		{name: "newline", in: "\na", n: 3, want: "\na"},
		{name: "multibyte", in: "éé", n: 3, want: "é"},
		{name: "invalid byte", in: "\xffa", n: 6, want: "\xff"},
		{name: "line separator", in: "\u2028", n: 3, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, capEncoded(tt.in, tt.n))
		})
	}
}
