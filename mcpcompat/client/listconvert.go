// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
)

// convertListResult converts a go-sdk list result into its mcp-go-shaped
// equivalent, decoding the items one at a time.
//
// A single item the compat types cannot represent is skipped with a warning
// instead of failing the whole page, so a backend with one odd tool still
// lists the rest. key is the JSON member that holds the items ("tools",
// "prompts", ...), items returns a pointer to the matching slice on T, and
// decode turns one raw item into its compat type.
//
// Only a malformed envelope (not an object, or items that are not an array)
// is an error.
func convertListResult[T, I any](
	ctx context.Context,
	src any,
	key string,
	items func(*T) *[]I,
	decode func(json.RawMessage) (I, error),
) (*T, error) {
	b, err := json.Marshal(src)
	if err != nil {
		return nil, fmt.Errorf("converting result: %w", err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(b, &envelope); err != nil {
		return nil, fmt.Errorf("converting result: %w", err)
	}
	rawItems := envelope[key]
	delete(envelope, key)

	// Everything but the items (cursor, _meta, ...) converts as before.
	rest, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("converting result: %w", err)
	}
	out := new(T)
	if err := json.Unmarshal(rest, out); err != nil {
		return nil, fmt.Errorf("converting result: %w", err)
	}

	var list []json.RawMessage
	if err := json.Unmarshal(rawItems, &list); err != nil && len(rawItems) > 0 {
		return nil, fmt.Errorf("converting result: %s: %w", key, err)
	}
	if list == nil {
		return out, nil
	}
	decoded := make([]I, 0, len(list))
	for i, raw := range list {
		item, err := decode(raw)
		if err != nil {
			slog.WarnContext(ctx, "skipping undecodable list item",
				"kind", key, "index", i, "name", itemName(raw), "error", err)
			continue
		}
		decoded = append(decoded, item)
	}
	*items(out) = decoded
	return out, nil
}

func convertTools(ctx context.Context, src any) (*mcp.ListToolsResult, error) {
	return convertListResult(ctx, src, "tools",
		func(r *mcp.ListToolsResult) *[]mcp.Tool { return &r.Tools }, decodeTool)
}

func convertResources(ctx context.Context, src any) (*mcp.ListResourcesResult, error) {
	return convertListResult(ctx, src, "resources",
		func(r *mcp.ListResourcesResult) *[]mcp.Resource { return &r.Resources }, decodeItem[mcp.Resource])
}

func convertPrompts(ctx context.Context, src any) (*mcp.ListPromptsResult, error) {
	return convertListResult(ctx, src, "prompts",
		func(r *mcp.ListPromptsResult) *[]mcp.Prompt { return &r.Prompts }, decodeItem[mcp.Prompt])
}

func convertResourceTemplates(ctx context.Context, src any) (*mcp.ListResourceTemplatesResult, error) {
	return convertListResult(ctx, src, "resourceTemplates",
		func(r *mcp.ListResourceTemplatesResult) *[]mcp.ResourceTemplate { return &r.ResourceTemplates },
		decodeItem[mcp.ResourceTemplate])
}

// decodeItem decodes one list item with the compat type's own unmarshaling.
func decodeItem[I any](raw json.RawMessage) (I, error) {
	var item I
	err := json.Unmarshal(raw, &item)
	return item, err
}

// decodeTool decodes one tool. When the typed input or output schema cannot
// be decoded (for example a schema shape the compat types cannot represent),
// the raw schema is kept in RawInputSchema or RawOutputSchema so the tool
// survives instead of being dropped.
func decodeTool(raw json.RawMessage) (mcp.Tool, error) {
	type toolAlias mcp.Tool
	aux := struct {
		*toolAlias
		// These shadow the alias fields of the same JSON name (they are
		// shallower, so encoding/json prefers them) so each schema is decoded
		// separately below.
		InputSchema  json.RawMessage `json:"inputSchema"`
		OutputSchema json.RawMessage `json:"outputSchema"`
	}{toolAlias: new(toolAlias)}
	if err := json.Unmarshal(raw, &aux); err != nil {
		return mcp.Tool{}, err
	}
	tool := mcp.Tool(*aux.toolAlias)

	if len(aux.InputSchema) > 0 {
		if err := json.Unmarshal(aux.InputSchema, &tool.InputSchema); err != nil {
			tool.InputSchema = mcp.ToolInputSchema{}
			tool.RawInputSchema = aux.InputSchema
		}
	}
	if len(aux.OutputSchema) > 0 && string(aux.OutputSchema) != "null" {
		if err := json.Unmarshal(aux.OutputSchema, &tool.OutputSchema); err != nil {
			tool.OutputSchema = mcp.ToolOutputSchema{}
			tool.RawOutputSchema = aux.OutputSchema
		}
	}
	return tool, nil
}

// itemName returns the item's "name" member, or "" when it has none, for log
// messages.
func itemName(raw json.RawMessage) string {
	var n struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(raw, &n)
	return n.Name
}
