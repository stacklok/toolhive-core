// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/client/transport"
	mcp "github.com/stacklok/toolhive-core/mcpcompat/mcp"
)

// TestErrorBodyEnrichment reproduces the authz case: a tool call denied with an
// HTTP 403 whose body says "Unauthorized". go-sdk's client would surface only
// "403 Forbidden" (status text, body dropped); the RoundTripper captures the
// body and mapCallError re-attaches it so callers (and ToolHive's authz e2e
// test) see "Unauthorized".
func TestErrorBodyEnrichment(t *testing.T) {
	t.Parallel()

	const bodyText = "Unauthorized: request denied by policy"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(bodyText))
	}))
	t.Cleanup(ts.Close)

	ctx := withErrCapture(context.Background())
	hc := buildHTTPClient(nil, nil, nil, 0)
	require.NotNil(t, hc)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL, http.NoBody)
	require.NoError(t, err)
	resp, err := hc.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	// The RoundTripper must have restored the body for downstream readers.
	restored, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, bodyText, string(restored), "response body must be restored")

	// Simulate go-sdk's status-only error and confirm enrichment surfaces the body.
	gosdkErr := fmt.Errorf(`calling "tools/call": %s`, http.StatusText(resp.StatusCode))
	assert.NotContains(t, gosdkErr.Error(), "Unauthorized", "precondition: go-sdk error lacks the body")

	enriched := mapCallError(ctx, gosdkErr)
	require.Error(t, enriched)
	assert.Contains(t, enriched.Error(), "Unauthorized", "enriched error must include the server body")
	assert.Contains(t, enriched.Error(), "403")
}

// TestErrorBodyEnrichment_NoCaptureNoop verifies enrichment is a no-op when no
// body was captured (e.g. a 2xx path or a non-HTTP error).
func TestErrorBodyEnrichment_NoCaptureNoop(t *testing.T) {
	t.Parallel()
	ctx := withErrCapture(context.Background())
	orig := fmt.Errorf("some transport failure")
	assert.Equal(t, orig, mapCallError(ctx, orig))
}

// TestCaptureErrorBody_FirstNon2xxWins checks the unscoped holder used by
// ordinary calls and SSE. Streamable Initialize now has separate send contexts;
// TestHandshakeCaptureContexts exercises those through the SDK.
func TestCaptureErrorBody_FirstNon2xxWins(t *testing.T) {
	t.Parallel()

	const (
		unauthorizedBody = `{"message":"401 Unauthorized"}`
		notFoundBody     = `{"error":"404 Not Found"}`
		wwwAuth          = `Bearer realm="GitLab", resource_metadata="https://gitlab.example/.well-known/oauth-protected-resource/mcp"`
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(notFoundBody))
			return
		}
		w.Header().Set("WWW-Authenticate", wwwAuth)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(unauthorizedBody))
	}))
	t.Cleanup(ts.Close)

	ctx := withErrCapture(context.Background())
	hc := buildHTTPClient(nil, nil, nil, 0)
	require.NotNil(t, hc)

	do := func(method string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, method, ts.URL, http.NoBody)
		require.NoError(t, err)
		resp, err := hc.Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	do(http.MethodPost)           // initialize, rejected with 401
	resp := do(http.MethodDelete) // session cleanup, 404

	// The 404 must pass through untouched for downstream readers.
	deleteBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, notFoundBody, string(deleteBody))

	// The holder must describe the 401, not the later 404.
	h := capturedErr(ctx)
	require.NotNil(t, h)
	assert.Equal(t, http.StatusUnauthorized, h.status, "cleanup DELETE must not overwrite the captured status")
	assert.Equal(t, unauthorizedBody, h.body)
	assert.Equal(t, []string{wwwAuth}, h.wwwAuthHdrs)

	// Classification must follow the 401: auth challenge, not legacy SSE.
	src := fmt.Errorf("calling initialize: %s", http.StatusText(http.StatusUnauthorized))
	mapped := mapConnectError(ctx, src)
	require.Error(t, mapped)
	assert.True(t, errors.Is(mapped, transport.ErrUnauthorized), "want ErrUnauthorized, got %v", mapped)
	assert.False(t, errors.Is(mapped, transport.ErrLegacySSEServer), "must not classify as legacy SSE, got %v", mapped)

	var authErr *transport.AuthorizationRequiredError
	require.True(t, errors.As(mapped, &authErr))
	assert.Equal(t,
		"https://gitlab.example/.well-known/oauth-protected-resource/mcp",
		authErr.ResourceMetadataURL,
		"resource metadata from the 401's WWW-Authenticate must survive")
}

func TestHandshakeCaptureContexts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		cancelInit bool
	}{
		{name: "notification failure and cleanup"},
		{name: "cancellation during initialize", cancelInit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					http.Error(w, "cleanup failure", http.StatusUnauthorized)
					return
				}
				var call struct {
					Method string          `json:"method"`
					ID     json.RawMessage `json:"id"`
				}
				if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				switch call.Method {
				case "server/discover":
					http.Error(w, "discovery failure", http.StatusUnauthorized)
				case "initialize":
					if tc.cancelInit {
						cancel()
						http.Error(w, "late response", http.StatusUnauthorized)
						return
					}
					w.Header().Set("Mcp-Session-Id", "test-session")
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`, call.ID)
				case "notifications/initialized":
					http.Error(w, "notification failure", http.StatusUnauthorized)
				default:
					w.WriteHeader(http.StatusAccepted)
				}
			}))
			defer ts.Close()
			seen := make(chan *sendErrorCapture, 8)
			c, err := NewStreamableHttpClient(ts.URL, transport.WithHTTPBasicClient(ts.Client()),
				transport.WithHTTPHeaderFunc(func(ctx context.Context) map[string]string {
					capture, _ := ctx.Value(sendErrorCaptureKey{}).(*sendErrorCapture)
					select {
					case seen <- capture:
					default:
						t.Error("too many handshake requests")
					}
					return nil
				}),
			)
			require.NoError(t, err)
			_, err = c.Initialize(ctx, mcp.InitializeRequest{})
			require.Error(t, err)
			require.GreaterOrEqual(t, len(seen), 2)
			discovery, initialize := <-seen, <-seen
			require.NotNil(t, discovery)
			require.NotNil(t, initialize)
			assert.NotSame(t, discovery, initialize)
			assert.NotContains(t, err.Error(), "discovery failure")

			if tc.cancelInit {
				assert.ErrorIs(t, err, context.Canceled)
				assert.NotErrorIs(t, err, transport.ErrUnauthorized)
				assert.NotContains(t, err.Error(), "late response")
				return
			}
			require.Len(t, seen, 2)
			notification, cleanup := <-seen, <-seen
			require.NotNil(t, notification)
			assert.NotSame(t, discovery, notification)
			assert.NotSame(t, initialize, notification)
			assert.Nil(t, cleanup, "cleanup uses the connection context, not a send context")
			assert.ErrorIs(t, err, transport.ErrUnauthorized)
			assert.Contains(t, err.Error(), "notification failure")
			assert.NotContains(t, err.Error(), "cleanup failure")
		})
	}
}

func TestHandshakeCaptureIgnoresDetachedLateResponses(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"canceled", "sealed"} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			capture := &sendErrorCapture{ctx: ctx}
			if reason == "canceled" {
				cancel()
			} else {
				assert.Nil(t, capture.finish())
			}
			// SDK cancellation notifications preserve values via WithoutCancel.
			detached := context.WithoutCancel(context.WithValue(ctx, sendErrorCaptureKey{}, capture))
			req := httptest.NewRequestWithContext(detached, http.MethodPost, "/", nil)
			body := io.NopCloser(strings.NewReader("late 401"))
			resp := &http.Response{StatusCode: http.StatusUnauthorized, Body: body}
			defer func() { _ = resp.Body.Close() }()
			captureErrorBody(req, resp)
			assert.Equal(t, body, resp.Body, "detached response body was not read or replaced")
			assert.Nil(t, capture.body)
		})
	}
}

func TestHandshakeCaptureFinishOverlapsCanceledRead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	capture := &sendErrorCapture{ctx: ctx}
	body := &blockedCaptureBody{started: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(body.release) })
	defer release()
	detached := context.WithoutCancel(context.WithValue(ctx, sendErrorCaptureKey{}, capture))
	req := httptest.NewRequestWithContext(detached, http.MethodPost, "/", nil)
	resp := &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(body)}
	readDone := make(chan struct{})
	go func() {
		captureErrorBody(req, resp)
		_ = resp.Body.Close()
		close(readDone)
	}()
	select {
	case <-body.started:
	case <-ctx.Done():
		t.Fatal("capture never began reading the response")
	}
	cancel()
	finished := make(chan *errBody, 1)
	go func() { finished <- capture.finish() }()
	select {
	case snapshot := <-finished:
		assert.Nil(t, snapshot)
	case <-time.After(10 * time.Second):
		t.Fatal("finish waited for the canceled response body")
	}
	release()
	select {
	case <-readDone:
	case <-time.After(10 * time.Second):
		t.Fatal("capture did not finish reading the response")
	}
	assert.Nil(t, capture.body, "the in-flight read must not publish after finish")
}

type blockedCaptureBody struct {
	started, release chan struct{}
}

func (b *blockedCaptureBody) Read(p []byte) (int, error) {
	close(b.started)
	<-b.release
	return copy(p, "late response"), io.EOF
}

func TestKeepsDiscoveryChallenge(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status int
		want   bool
	}{
		{http.StatusBadRequest, true},
		{http.StatusNotFound, true},
		{http.StatusMethodNotAllowed, true},
		{http.StatusUnauthorized, false},
		{http.StatusForbidden, false},
		{http.StatusInternalServerError, false},
		{http.StatusServiceUnavailable, false},
		{http.StatusOK, false},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, keepsDiscoveryChallenge(tc.status))
		})
	}
}
