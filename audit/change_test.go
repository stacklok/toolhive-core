// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRemovedID = "u-3"

func TestChanges_SecretFieldNameOnly(t *testing.T) {
	t.Parallel()

	const secret = "s3cr3t-api-key-value"
	tests := []struct {
		name   string
		change Change
		want   string
	}{
		{
			name:   "plain field",
			change: FieldChange("limit", "1000", "1000000"),
			want:   `{"field":"limit","before":"1000","after":"1000000"}`,
		},
		{
			name:   "plain field created",
			change: FieldChange("color", "", "blue"),
			want:   `{"field":"color","before":"","after":"blue"}`,
		},
		{
			name:   "secret field",
			change: SecretFieldChange("api_key"),
			want:   `{"field":"api_key","secret":true}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			enc, err := json.Marshal(tt.change)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(enc))
		})
	}

	t.Run("secret value appears nowhere in the line", func(t *testing.T) {
		t.Parallel()
		// The caller holds the old and new secret. Recorded as a plain field
		// change they reach the line, which shows the check can see them.
		// Recorded as a secret change, which has no slot for a value, only
		// the field name does.
		oldSecret, newSecret := secret, secret+"-rotated"
		b, _ := newTestBuilder(t)

		plain := render(t, mustBuild(userCtx(), t, b, WithChanges(FieldChange("api_key", oldSecret, newSecret))))[0]
		require.True(t, bytes.Contains(plain, []byte(oldSecret)), "the check detects a secret in the line")

		line := render(t, mustBuild(userCtx(), t, b, WithChanges(SecretFieldChange("api_key"))))[0]
		assert.False(t, bytes.Contains(line, []byte(oldSecret)))
		assert.False(t, bytes.Contains(line, []byte(newSecret)))
		changes := decode(t, line)["metadata"].(map[string]any)["extra"].(map[string]any)["changes"]
		assert.Equal(t, []any{map[string]any{"field": "api_key", "secret": true}}, changes)
	})

	t.Run("fmt never prints values", func(t *testing.T) {
		t.Parallel()
		c := FieldChange("password_hint", secret, secret)
		for _, verb := range []string{"%v", "%+v", "%s", "%#v"} {
			assert.NotContains(t, fmt.Sprintf(verb, c), secret, verb)
		}
	})
}

func TestChanges_MembersAddedRemoved(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		added   []string
		removed []string
		want    string
	}{
		{
			name:    "added and removed",
			added:   []string{testUserID, "u-2"},
			removed: []string{testRemovedID},
			want:    `{"field":"members","added":["u-1","u-2"],"removed":["u-3"]}`,
		},
		{
			name:  "only added",
			added: []string{testUserID},
			want:  `{"field":"members","added":["u-1"],"removed":[]}`,
		},
		{
			name:    "only removed",
			removed: []string{testRemovedID},
			want:    `{"field":"members","added":[],"removed":["u-3"]}`,
		},
		{
			name: "no members",
			want: `{"field":"members","added":[],"removed":[]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, _ := newTestBuilder(t)
			events := mustBuild(userCtx(), t, b, WithChanges(MembersChange("members", tt.added, tt.removed)))
			require.Len(t, events, 1)
			changes := decode(t, render(t, events)[0])["metadata"].(map[string]any)["extra"].(map[string]any)["changes"]
			got, err := json.Marshal(changes.([]any)[0])
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}

	t.Run("input slices are copied", func(t *testing.T) {
		t.Parallel()
		added, removed := []string{testUserID}, []string{testRemovedID}
		c := MembersChange("members", added, removed)
		added[0], removed[0] = "changed", "changed"
		enc, err := json.Marshal(c)
		require.NoError(t, err)
		assert.JSONEq(t, `{"field":"members","added":["u-1"],"removed":["u-3"]}`, string(enc))
	})
}
