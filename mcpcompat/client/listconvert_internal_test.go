// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
)

// objectSchema returns an object schema; props, when set, becomes "properties".
func objectSchema(props any) map[string]any {
	s := map[string]any{"type": typeObject}
	if props != nil {
		s["properties"] = props
	}
	return s
}

const (
	keyInput   = "inputSchema"
	keyName    = "name"
	typeObject = "object"
)

func toolsOf(t *testing.T, src any) *mcp.ListToolsResult {
	t.Helper()
	res, err := convertTools(context.Background(), src)
	require.NoError(t, err)
	return res
}

func TestConvertListResult_Tools(t *testing.T) {
	t.Parallel()

	goodTool := func(name string) map[string]any {
		return map[string]any{keyName: name, keyInput: objectSchema(nil)}
	}

	tests := []struct {
		name      string
		tools     []any
		wantNames []string
		check     func(t *testing.T, tools []mcp.Tool)
	}{
		{
			name:      "all items decode",
			tools:     []any{goodTool("good"), goodTool("also-good")},
			wantNames: []string{"good", "also-good"},
		},
		{
			name:      "item with the wrong shape is skipped",
			tools:     []any{goodTool("good"), map[string]any{keyName: 42}, goodTool("last")},
			wantNames: []string{"good", "last"},
		},
		{
			name: "undecodable output schema falls back to the raw schema",
			tools: []any{map[string]any{
				keyName:        "odd-output",
				keyInput:       objectSchema(nil),
				"outputSchema": objectSchema(5),
			}},
			wantNames: []string{"odd-output"},
			check: func(t *testing.T, tools []mcp.Tool) {
				t.Helper()
				assert.JSONEq(t, `{"type":"object","properties":5}`, string(tools[0].RawOutputSchema))
				assert.Equal(t, typeObject, tools[0].InputSchema.Type, "the input schema still decodes typed")
				_, err := tools[0].MarshalJSON()
				assert.NoError(t, err, "a fallback tool must still marshal")
			},
		},
		{
			name: "undecodable input schema falls back to the raw schema",
			tools: []any{map[string]any{
				keyName:  "odd-input",
				keyInput: objectSchema(5),
			}},
			wantNames: []string{"odd-input"},
			check: func(t *testing.T, tools []mcp.Tool) {
				t.Helper()
				assert.JSONEq(t, `{"type":"object","properties":5}`, string(tools[0].RawInputSchema))
			},
		},
		{
			name:      "empty list stays an empty, non-nil slice",
			tools:     []any{},
			wantNames: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res := toolsOf(t, map[string]any{"tools": tt.tools, "nextCursor": "c1"})
			names := make([]string, 0, len(res.Tools))
			for _, tool := range res.Tools {
				names = append(names, tool.Name)
			}
			assert.Equal(t, tt.wantNames, names)
			assert.Equal(t, mcp.Cursor("c1"), res.NextCursor, "the cursor must survive")
			if tt.check != nil {
				tt.check(t, res.Tools)
			}
		})
	}
}

func TestConvertListResult_MissingItems(t *testing.T) {
	t.Parallel()
	res := toolsOf(t, map[string]any{"nextCursor": "c"})
	assert.Nil(t, res.Tools)
	assert.Equal(t, mcp.Cursor("c"), res.NextCursor)
}

func TestConvertListResult_MalformedEnvelope(t *testing.T) {
	t.Parallel()
	_, err := convertTools(context.Background(), map[string]any{"tools": "nope"})
	require.Error(t, err)
}

func TestConvertListResult_OtherKinds(t *testing.T) {
	t.Parallel()

	prompts, err := convertPrompts(context.Background(),
		map[string]any{"prompts": []any{map[string]any{keyName: "p"}, map[string]any{keyName: 1}}})
	require.NoError(t, err)
	require.Len(t, prompts.Prompts, 1)
	assert.Equal(t, "p", prompts.Prompts[0].Name)

	resources, err := convertResources(context.Background(),
		map[string]any{"resources": []any{map[string]any{"uri": "file:///a", keyName: "a"}, map[string]any{"uri": 1}}})
	require.NoError(t, err)
	require.Len(t, resources.Resources, 1)
}
