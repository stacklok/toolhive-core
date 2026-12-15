// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client_test

// JSON-RPC error preservation and non-2xx status handling over a real client.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/client"
	"github.com/stacklok/toolhive-core/mcpcompat/client/transport"
	mcp "github.com/stacklok/toolhive-core/mcpcompat/mcp"
)

// maxCapturedBody is the real error-body capture limit from errorbody.go,
// exposed via export_test.go so this test tracks it if it changes.
const maxCapturedBody = client.MaxCapturedErrBody

// TestProtocolStatus_JSONRPCErrorPreserved verifies that a JSON-RPC error body
// carried by a non-2xx response reaches the caller intact (go-sdk v1.8 decodes
// it) and that the shim does not reclassify it as an auth or session failure.
func TestProtocolStatus_JSONRPCErrorPreserved(t *testing.T) {
	t.Parallel()

	const (
		code = -32602 // invalid params
		msg  = "bad arguments for echo"
	)
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity} {
		t.Run(fmt.Sprintf("http_%d", status), func(t *testing.T) {
			t.Parallel()
			arm := armed()
			ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, call rpcCall) {
				writeRPCError(w, status, call.ID, code, msg, map[string]any{"field": "arguments"})
			}))
			c := newInitializedClient(t, ss.URL)

			ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
			defer cancel()
			_, err := callEcho(ctx, c, "x")
			require.Error(t, err)

			var wire *jsonrpc.Error
			require.True(t, errors.As(err, &wire), "JSON-RPC error must survive the non-2xx status: %v", err)
			assert.Equal(t, int64(code), wire.Code)
			assert.Equal(t, msg, wire.Message)
			assert.JSONEq(t, `{"field":"arguments"}`, string(wire.Data))

			assert.False(t, errors.Is(err, transport.ErrUnauthorized), "must not classify as unauthorized: %v", err)
			assert.False(t, errors.Is(err, transport.ErrSessionTerminated), "must not classify as terminated: %v", err)
			assert.False(t, errors.Is(err, mcp.ErrMethodNotFound), "must not classify as method-not-found: %v", err)

			requireUsable(t, c, "after-"+fmt.Sprint(status))
		})
	}
}

// TestProtocolStatus_TransientStatusBodyStillReachesCaller documents the SDK
// contract for transient statuses: go-sdk v1.8 does not decode JSON-RPC bodies
// for 429/5xx (it reports only the status text), so the shim's error-body
// capture is what keeps the server's detail visible.
func TestProtocolStatus_TransientStatusBodyStillReachesCaller(t *testing.T) {
	t.Parallel()
	arm := armed()
	ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, call rpcCall) {
		writeRPCError(w, http.StatusServiceUnavailable, call.ID, -32000, "backend overloaded", nil)
	}))
	c := newInitializedClient(t, ss.URL)

	ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
	defer cancel()
	_, err := callEcho(ctx, c, "x")
	require.Error(t, err)

	assert.Contains(t, err.Error(), "request failed with status 503")
	assert.Contains(t, err.Error(), "backend overloaded", "captured body must be re-attached")
	assert.False(t, errors.Is(err, transport.ErrUnauthorized))
	assert.False(t, errors.Is(err, transport.ErrSessionTerminated))

	requireUsable(t, c, "after-503")
}

// TestProtocolStatus_Bare404WithJSONRPCBody pins the CURRENT precedence: the
// MCP spec reserves HTTP 404 for a terminated session, so the shim reports
// ErrSessionTerminated for any 404 except one carrying JSON-RPC method-not-found.
// The decoded JSON-RPC error stays reachable through errors.As.
//
// This broad rule is deliberate. Session-not-found 404s carry JSON-RPC error
// bodies in practice, and ToolHive's own proxy (pkg/transport/session,
// WriteNotFound) even echoes the request ID in them, so neither the body nor a
// matching ID can tell an expired session from an application error. ToolHive's
// vMCP relies on 404 -> ErrSessionTerminated -> re-initialize; weakening it
// would leave clients retrying a dead session forever. The cost is an
// occasional unnecessary re-initialize when a server reports an application
// error with 404 (go-sdk itself keeps the connection open for those, which is
// why the session below is still usable).
func TestProtocolStatus_Bare404WithJSONRPCBody(t *testing.T) {
	t.Parallel()

	echoID := func(call rpcCall) any { return call.ID }
	for _, tc := range []struct {
		name string
		id   func(rpcCall) any
		code int
		msg  string
		// sdkKeepsConn is true when go-sdk decodes the body as a JSON-RPC
		// error and keeps the connection open. It cannot decode a null-ID
		// response, so it falls back to its own session-missing path and
		// closes the connection.
		sdkKeepsConn bool
	}{
		{"ToolHive proxy session not found (echoed ID)", echoID, -32001, "Session not found", true},
		{"TypeScript SDK session not found (null ID)", func(rpcCall) any { return nil }, -32001, "Session not found", false},
		{"Python SDK session terminated (placeholder ID)",
			func(rpcCall) any { return "server-error" }, -32600, "Session has been terminated", true},
		{"application error with echoed ID", echoID, -32002, "resource gone", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			arm := armed()
			ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, call rpcCall) {
				writeRPCError(w, http.StatusNotFound, tc.id(call), tc.code, tc.msg, nil)
			}))
			c := newInitializedClient(t, ss.URL)

			ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
			defer cancel()
			_, err := callEcho(ctx, c, "x")
			require.Error(t, err)
			assert.True(t, errors.Is(err, transport.ErrSessionTerminated), "got %v", err)
			assert.False(t, errors.Is(err, mcp.ErrMethodNotFound), "got %v", err)
			assert.Contains(t, err.Error(), tc.msg, "the server's message must stay visible")

			if tc.sdkKeepsConn {
				requireUsable(t, c, "after-404-json-rpc")
			}
		})
	}
}

// TestProtocolStatus_ContinuousListeningHandshake exercises the SDK's
// connection-context GET between legacy initialize and notifications/initialized.
func TestProtocolStatus_ContinuousListeningHandshake(t *testing.T) {
	t.Parallel()
	const (
		modernVersion  = "2026-07-28"
		listenerDetail = "standalone listener failed: "
	)
	for _, tc := range []struct {
		name, version, contentType   string
		wantFailure, cancelBeforeGET bool
	}{
		{name: "fatal listener", version: fallbackTestLegacyVersion, contentType: "text/event-stream", wantFailure: true},
		{name: "fatal listener after cancellation", version: fallbackTestLegacyVersion, contentType: "text/event-stream",
			wantFailure: true, cancelBeforeGET: true},
		{name: "ignored listener", version: fallbackTestLegacyVersion, contentType: "text/plain"},
		{name: "modern discovery", version: modernVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var discovers, initializes, notifies, gets atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
			defer cancel()
			ss := newStatusServer(t, func(w http.ResponseWriter, r *http.Request, call rpcCall) bool {
				switch {
				case call.Method == discoverMethod:
					discovers.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": call.ID,
						"result": map[string]any{"supportedVersions": []string{tc.version}, "capabilities": map[string]any{}},
					})
				case call.Method == initializeMethod:
					initializes.Add(1)
					return false
				case call.Method == "notifications/initialized":
					notifies.Add(1)
					return false
				case r.Method == http.MethodGet:
					gets.Add(1)
					if tc.cancelBeforeGET {
						cancel() // The GET uses the detached connection context.
					}
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(http.StatusNotImplemented)
					_, _ = io.WriteString(w, listenerDetail+strings.Repeat("x", 2*maxCapturedBody)+"TAIL-MARKER")
				default:
					return false
				}
				return true
			})
			hc := ss.Client()
			counter := &listenerReadCounter{RoundTripper: hc.Transport}
			hc.Transport = counter
			c, err := client.NewStreamableHttpClient(ss.URL, transport.WithHTTPBasicClient(hc), transport.WithContinuousListening())
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			res, err := c.Initialize(ctx, initRequest())

			assert.EqualValues(t, 1, discovers.Load())
			if tc.version == modernVersion {
				require.NoError(t, err)
				assert.Equal(t, modernVersion, res.ProtocolVersion)
				assert.Zero(t, initializes.Load())
				assert.Zero(t, notifies.Load())
				assert.Zero(t, gets.Load())
				return
			}
			assert.EqualValues(t, 1, initializes.Load())
			assert.EqualValues(t, 1, gets.Load())
			assert.EqualValues(t, 1, counter.closes.Load(), "SDK closes the original GET body")
			if tc.wantFailure {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "standalone SSE stream")
				if tc.cancelBeforeGET {
					assert.NotContains(t, err.Error(), listenerDetail)
				} else {
					assert.Contains(t, err.Error(), "request failed with status 501: "+listenerDetail)
				}
				assert.NotContains(t, err.Error(), "TAIL-MARKER")
				assert.EqualValues(t, maxCapturedBody, counter.bytesRead.Load(), "reads of the original listener body")
				assert.Zero(t, notifies.Load())
				assert.False(t, c.IsInitialized())
			} else {
				require.NoError(t, err)
				assert.EqualValues(t, 1, notifies.Load())
				assert.Zero(t, counter.reads.Load(), "ignored listener body must not be read")
			}
		})
	}
}

type listenerReadCounter struct {
	http.RoundTripper
	reads, bytesRead, closes atomic.Int64
}

func (c *listenerReadCounter) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(req)
	if err == nil && req.Method == http.MethodGet {
		resp.Body = &countedListenerBody{ReadCloser: resp.Body, counter: c}
	}
	return resp, err
}

type countedListenerBody struct {
	io.ReadCloser
	counter *listenerReadCounter
}

func (b *countedListenerBody) Read(p []byte) (int, error) {
	b.counter.reads.Add(1)
	n, err := b.ReadCloser.Read(p)
	b.counter.bytesRead.Add(int64(n))
	return n, err
}

func (b *countedListenerBody) Close() error {
	b.counter.closes.Add(1)
	return b.ReadCloser.Close()
}

// TestProtocolStatus_ErrorBodyIsBounded verifies an oversized error body neither
// hangs the client nor is re-attached beyond the capture limit.
func TestProtocolStatus_ErrorBodyIsBounded(t *testing.T) {
	t.Parallel()
	arm := armed()
	huge := strings.Repeat("A", 8*maxCapturedBody) + "TAIL-MARKER"
	ss := newStatusServer(t, onMethod("tools/call", arm, func(w http.ResponseWriter, _ rpcCall) {
		http.Error(w, huge, http.StatusForbidden)
	}))
	c := newInitializedClient(t, ss.URL)

	ctx, cancel := context.WithTimeout(context.Background(), statusTestTimeout)
	defer cancel()
	_, err := callEcho(ctx, c, "x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "request failed with status 403")
	assert.LessOrEqual(t, len(err.Error()), maxCapturedBody+512, "captured body must respect the 8 KiB cap")
	assert.NotContains(t, err.Error(), "TAIL-MARKER")
	// Recovery is not asserted: go-sdk treats a 4xx without a JSON-RPC body as
	// a fatal connection error.
}
