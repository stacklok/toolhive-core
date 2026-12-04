// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

			jwtShaped, err := checkStrictJSON([]byte(tt.input))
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
