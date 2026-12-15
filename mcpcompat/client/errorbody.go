// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	gosdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// go-sdk v1.8 decodes JSON-RPC error bodies from non-2xx responses, but for
// plain-text bodies it reports only http.StatusText(code). The shim still needs
// those bodies for mcp-go-compatible actionable detail, the numeric HTTP status
// for error classification, and WWW-Authenticate headers for RFC 9728 discovery.
// The client installs a RoundTripper that captures these into a per-call holder
// carried on the request context, and the error mappers enrich the returned error.

// maxCapturedErrBody bounds how much of an error response body we read.
const maxCapturedErrBody = 8 << 10 // 8 KiB

type errBody struct {
	status      int
	body        string
	wwwAuthHdrs []string // captured WWW-Authenticate header values (RFC 9728)
}

type errBodyKey struct{}

type connectErrorCaptureKey struct{}
type sendErrorCaptureKey struct{}

// Connect sends the handshake messages serially. Only its sending middleware
// updates discovery and terminal. The standalone listener uses the connection
// context and has a separate capture, sealed when Connect returns.
type connectErrorCapture struct {
	discovery *errBody
	terminal  *errBody
	listener  sendErrorCapture
}

func connectWithErrorCapture(
	ctx context.Context, client *gosdk.Client, tr gosdk.Transport, streamable bool,
) (*gosdk.ClientSession, error) {
	if !streamable {
		ctx = withErrCapture(ctx)
		session, err := client.Connect(ctx, tr, nil)
		if err != nil {
			return nil, mapConnectError(ctx, err)
		}
		return session, nil
	}

	handshake := &connectErrorCapture{listener: sendErrorCapture{ctx: ctx}}
	client.AddSendingMiddleware(captureHandshakeSend)
	ctx = context.WithValue(ctx, connectErrorCaptureKey{}, handshake)
	session, err := client.Connect(ctx, tr, nil)
	listener := handshake.listener.finish()
	if err == nil {
		return session, nil
	}
	body := handshake.terminal
	// The SDK may ignore a GET rejection (e.g. 405 or a non-SSE content
	// type). Only use its capture when the SDK reports the listener failure.
	if body == nil && listener != nil && strings.Contains(err.Error(), "standalone SSE stream:") {
		body = listener
	}
	if body == nil {
		return nil, err // No HTTP rejection to classify.
	}
	return nil, mapConnectError(context.WithValue(ctx, errBodyKey{}, body), err)
}

func captureHandshakeSend(next gosdk.MethodHandler) gosdk.MethodHandler {
	return func(ctx context.Context, method string, req gosdk.Request) (gosdk.Result, error) {
		handshake, _ := ctx.Value(connectErrorCaptureKey{}).(*connectErrorCapture)
		if handshake == nil || (method != "server/discover" && method != "initialize" && method != "notifications/initialized") {
			return next(ctx, method, req)
		}
		capture := &sendErrorCapture{ctx: ctx}
		result, err := next(context.WithValue(ctx, sendErrorCaptureKey{}, capture), method, req)
		body := capture.finish()
		if err == nil {
			body = nil
		}
		switch method {
		case "server/discover":
			handshake.discovery = body
		case "initialize":
			// A protected modern-only endpoint may reject the probe with 401
			// and then reject the legacy initialize without checking auth:
			// 400 from header validation (the draft spec's answer to a legacy
			// request), or 404/405 when it has no legacy route. The 401
			// challenge still applies to the same URL, so keep it.
			if body != nil && keepsDiscoveryChallenge(body.status) &&
				handshake.discovery != nil && handshake.discovery.status == http.StatusUnauthorized {
				body = handshake.discovery
			}
			handshake.terminal = body
		case "notifications/initialized":
			handshake.terminal = body
		}
		return result, err
	}
}

// keepsDiscoveryChallenge reports whether a legacy initialize rejection with
// status says only that the endpoint does not speak the legacy protocol, so a
// 401 from server/discover stays the authoritative failure. Other statuses
// (403, 5xx, a 200 with a JSON-RPC error) describe the initialize request itself.
func keepsDiscoveryChallenge(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	default:
		return false
	}
}

// The SDK's asynchronous cancellation notification inherits the send's context
// values, but not its cancellation. Check the original context and seal the
// capture on return from the middleware so late responses cannot change it.
type sendErrorCapture struct {
	ctx context.Context
	mu  sync.Mutex
	// A non-nil body is immutable once published.
	body   *errBody
	closed bool
}

func (c *sendErrorCapture) record(resp *http.Response) {
	c.mu.Lock()
	active := !c.closed && c.body == nil && c.ctx.Err() == nil
	c.mu.Unlock()
	if !active {
		return
	}
	c.publish(readErrorBody(resp))
}

func (c *sendErrorCapture) publish(body errBody) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.body == nil && c.ctx.Err() == nil {
		c.body = &body
	}
}

func (c *sendErrorCapture) limitListenerBody(resp *http.Response) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed || resp.Body == nil {
		return
	}

	// The SDK may consume a detached GET after Initialize is canceled, or
	// close it without reading. Limit actual reads independently of whether
	// we can still publish a diagnostic.
	var excerpt bytes.Buffer
	body := errorResponseMetadata(resp)
	resp.Body = &listenerErrorBody{
		Closer: resp.Body,
		reader: io.TeeReader(io.LimitReader(resp.Body, maxCapturedErrBody), &excerpt),
		onEOF: func() {
			candidate := body
			candidate.body = excerpt.String()
			c.publish(candidate)
		},
	}
}

type listenerErrorBody struct {
	io.Closer
	reader io.Reader
	onEOF  func()
}

func (b *listenerErrorBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	if err == io.EOF {
		b.onEOF()
	}
	return n, err
}

func (c *sendErrorCapture) finish() *errBody {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	body := c.body
	c.body = nil
	if c.ctx.Err() != nil {
		return nil
	}
	return body
}

// withErrCapture returns a context carrying a holder for a captured non-2xx
// response body. Pass the returned context to the underlying request so the
// RoundTripper can populate it, then hand the same context to mapCallError /
// mapConnectError to enrich the error.
func withErrCapture(ctx context.Context) context.Context {
	return context.WithValue(ctx, errBodyKey{}, &errBody{})
}

func capturedErr(ctx context.Context) *errBody {
	if v, ok := ctx.Value(errBodyKey{}).(*errBody); ok {
		return v
	}
	return nil
}

// captureErrorBody records the first HTTP rejection in the appropriate context
// holder and restores the bounded body for the SDK. Redirect responses are not
// captured; their final response still carries the send's context.
func captureErrorBody(req *http.Request, resp *http.Response) {
	if resp == nil || resp.StatusCode < 400 {
		return
	}
	if capture, ok := req.Context().Value(sendErrorCaptureKey{}).(*sendErrorCapture); ok {
		capture.record(resp)
		return
	}
	if handshake, ok := req.Context().Value(connectErrorCaptureKey{}).(*connectErrorCapture); ok {
		// Use the original method so a cleanup DELETE redirected to GET
		// cannot enter the listener capture. Scoped POST redirects above
		// still belong to their original send.
		for req.Response != nil && req.Response.Request != nil {
			req = req.Response.Request
		}
		if req.Method == http.MethodGet {
			handshake.listener.limitListenerBody(resp)
		}
		return
	}
	// Keep the first rejection for ordinary calls and the legacy SSE handshake.
	h := capturedErr(req.Context())
	if h == nil || h.status != 0 || resp.Body == nil {
		return
	}
	*h = readErrorBody(resp)
}

func errorResponseMetadata(resp *http.Response) errBody {
	return errBody{
		status:      resp.StatusCode,
		wwwAuthHdrs: slices.Clone(resp.Header.Values("WWW-Authenticate")),
	}
}

func readErrorBody(resp *http.Response) errBody {
	h := errorResponseMetadata(resp)
	if resp.Body == nil {
		return h
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCapturedErrBody))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	if err == nil {
		h.body = string(data)
	}
	return h
}
