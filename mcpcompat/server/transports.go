// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	gosdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// bothAcceptMediaTypes is the Accept header value the go-sdk Streamable HTTP and
// SSE handlers require on a POST. mcp-go's server ignored Accept entirely, so
// clients such as ToolHive's tests that POST with only Content-Type set (no
// Accept) must be tolerated; the shim injects this value when either required
// media type is absent to restore that leniency.
const bothAcceptMediaTypes = "application/json, text/event-stream"

// ensureAcceptMediaTypes restores mcp-go's Accept-header leniency: the go-sdk
// handlers reject a request whose Accept header does not advertise both
// application/json and text/event-stream. When either is missing this sets the
// Accept header to advertise both so the request is accepted, matching mcp-go.
func ensureAcceptMediaTypes(r *http.Request) {
	var jsonOK, streamOK bool
	for _, value := range r.Header.Values("Accept") {
		for _, part := range strings.Split(value, ",") {
			mediaType, _, err := mime.ParseMediaType(part)
			if err != nil {
				continue
			}
			switch mediaType {
			case "application/json", "application/*", "*/*":
				jsonOK = true
			}
			switch mediaType {
			case "text/event-stream", "text/*", "*/*":
				streamOK = true
			}
		}
	}
	if !jsonOK || !streamOK {
		r.Header.Set("Accept", bothAcceptMediaTypes)
	}
}

// --- stdio -----------------------------------------------------------------

// StdioOption configures the stdio server (retained for API compatibility).
type StdioOption func(*stdioConfig)

type stdioConfig struct{}

// ServeStdio runs the MCP server over stdio until the context is done. It
// mirrors mcp-go's server.ServeStdio.
func ServeStdio(server *MCPServer, _ ...StdioOption) error {
	srv, err := server.buildServer(nil, false)
	if err != nil {
		return err
	}
	return srv.Run(context.Background(), &gosdk.StdioTransport{})
}

// --- Streamable HTTP -------------------------------------------------------

// HTTPContextFunc customizes the request context for HTTP transports.
type HTTPContextFunc func(ctx context.Context, r *http.Request) context.Context

// StreamableHTTPOption configures a StreamableHTTPServer.
type StreamableHTTPOption func(*StreamableHTTPServer)

// StreamableHTTPServer serves the MCP server over the Streamable HTTP transport.
// It implements http.Handler so it can be mounted on an http.ServeMux, and also
// offers Start/Shutdown for standalone use.
type StreamableHTTPServer struct {
	mcp          *MCPServer
	endpointPath string
	contextFunc  HTTPContextFunc
	sessionIDMgr SessionIdManager
	callGate     CallGate
	// heartbeat is the passive SSE keep-alive comment interval for GET streams;
	// ≤ 0 disables it. See WithHeartbeatInterval.
	heartbeat time.Duration
	// disableLocalhostProtection turns off go-sdk's DNS-rebinding/localhost
	// protection (which 403s requests on a loopback listener with a non-localhost
	// Host header). mcp-go had no such protection; local proxies with custom Host
	// headers need it disabled. See WithDisableLocalhostProtection.
	disableLocalhostProtection bool
	// stateless enables MCP 2026-07-28 stateless Streamable HTTP serving
	// (go-sdk's StreamableHTTPOptions.Stateless): every POST is served by a
	// fresh, temporary session (no initialize handshake, no Mcp-Session-Id) that
	// go-sdk tears down when the request completes. See WithStateless.
	stateless bool
	// sessionIdleTimeout closes a session after this long without a request;
	// zero keeps sessions until DELETE. See WithSessionIdleTimeout.
	sessionIdleTimeout time.Duration

	once     sync.Once
	handler  http.Handler
	buildErr error
	httpSrv  *http.Server

	// rehydrated holds sessions that were created on another replica and
	// reconstructed here (see the rehydration path in ServeHTTP). Guarded by
	// rehydratedMu. These use a custom StreamableServerTransport (SSE responses)
	// rather than the go-sdk StreamableHTTPHandler, because the handler 404s any
	// session ID it did not create itself.
	rehydratedMu sync.Mutex
	rehydrated   map[string]*rehydratedSession
}

// rehydratedSession is a session reconstructed from cross-replica shared state
// (validated via the SessionIdManager) and served by a per-session go-sdk
// StreamableServerTransport.
type rehydratedSession struct {
	transport *gosdk.StreamableServerTransport
	session   *gosdk.ServerSession
	// idle applies WithSessionIdleTimeout to this session, which the go-sdk
	// StreamableHTTPHandler (and so its SessionTimeout) never sees. Nil when
	// the timeout is disabled.
	idle *idleTimer
}

// idleTimer runs onIdle once no POST has been in flight for timeout. It
// mirrors the go-sdk StreamableHTTPHandler's SessionTimeout accounting (only
// POSTs count as activity; the countdown is paused while any is in flight) so
// rehydrated sessions are reaped by the same rule as local ones. A nil
// *idleTimer is inert.
type idleTimer struct {
	timeout time.Duration
	mu      sync.Mutex
	timer   *time.Timer // nil once stopped
	active  int
}

// newIdleTimer starts the countdown, or returns nil when timeout is not
// positive.
func newIdleTimer(timeout time.Duration, onIdle func()) *idleTimer {
	if timeout <= 0 {
		return nil
	}
	return &idleTimer{timeout: timeout, timer: time.AfterFunc(timeout, onIdle)}
}

// beginPOST pauses the countdown while a POST is being served.
func (t *idleTimer) beginPOST() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.timer == nil {
		return
	}
	if t.active == 0 {
		t.timer.Stop()
	}
	t.active++
}

// endPOST restarts the countdown once no POST is in flight.
func (t *idleTimer) endPOST() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.timer == nil {
		return
	}
	t.active--
	if t.active == 0 {
		t.timer.Reset(t.timeout)
	}
}

// stop cancels the countdown permanently.
func (t *idleTimer) stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}

// defaultRehydratedProtocolVersion is the MCP protocol version seeded into a
// rehydrated session when the request carries no MCP-Protocol-Version header. It
// matches a widely-supported spec revision; clients that resumed a session send
// the negotiated version header, which takes precedence.
const defaultRehydratedProtocolVersion = "2025-06-18"

// mcpProtocolVersionHeader is the HTTP header carrying the negotiated MCP
// protocol version on subsequent (post-initialize) requests.
const mcpProtocolVersionHeader = "MCP-Protocol-Version"

// NewStreamableHTTPServer creates a Streamable HTTP server for the MCP server.
func NewStreamableHTTPServer(server *MCPServer, opts ...StreamableHTTPOption) *StreamableHTTPServer {
	s := &StreamableHTTPServer{mcp: server, endpointPath: "/mcp"}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// WithEndpointPath sets the HTTP path the server is mounted at.
func WithEndpointPath(endpointPath string) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.endpointPath = endpointPath }
}

// WithSessionIdManager supplies a session ID manager that drives cross-replica
// session lifecycle.
//
// The manager IS wired into the SDK's session lifecycle:
//   - Generate is installed as the go-sdk Server's GetSessionID (buildServer),
//     so the SDK mints session IDs through it — this is where ToolHive's manager
//     creates the placeholder session record that OnRegisterSession later
//     promotes.
//   - Validate is called on EVERY request carrying a session ID: for local
//     sessions (initialized on this instance) it is validated per-request so a
//     session terminated in the shared store (e.g. via a DELETE on another
//     replica) is rejected here, its local bookkeeping dropped and its go-sdk
//     session closed; for cross-replica sessions it drives lazy eviction on
//     each request.
//   - Terminate is forwarded the session ID on a DELETE so ToolHive's shared
//     session storage is cleaned up in lockstep with the local session.
//
// The single-replica fast path (no manager) is preserved: there is nothing to
// validate against, so local sessions route straight through to the go-sdk
// handler.
func WithSessionIdManager(manager SessionIdManager) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.sessionIDMgr = manager }
}

// WithHeartbeatInterval sets the passive SSE keep-alive interval for GET
// streams. A positive interval enables the keep-alive; an interval ≤ 0 disables
// it (mcp-go parity: mcp-go's default was no heartbeat, a positive interval
// opts in). The keep-alive is implemented at the HTTP layer by keepAliveWriter,
// which wraps the GET stream's ResponseWriter and injects an SSE comment once
// per interval, on BOTH the local go-sdk handler path and the cross-replica
// serveRehydrated path. The first comment is emitted after one full interval.
//
// The payload is an SSE comment (": keep-alive"), NOT a JSON-RPC ping. This
// diverges deliberately from mcp-go, which sent a full ping REQUEST event: a
// conforming client answers a ping with a response POST carrying an ID the
// go-sdk server never issued, so every tick would generate unknown-request-ID
// handling. An SSE comment is ignored by every conforming SSE parser and is
// invisible at the JSON-RPC layer (see keepAliveComment).
//
// This does NOT wire go-sdk's ServerOptions.KeepAlive, and must not: go-sdk's
// KeepAlive sends an ACTIVE ping request (server→client) each interval and
// session.Close()s on failure. Under JSONResponse mode that ping routes to the
// standalone SSE stream, so a JSON-only client (no GET stream — the shim
// client's own default) would have its session evicted on the first tick. The
// passive comment-based keep-alive avoids that by writing only to an
// already-open GET stream and never awaiting a response.
//
// The keep-alive is load-bearing, not merely nice to have: elicitation and all
// server→client notifications (list_changed, progress, logging,
// resources/updated, elicitation/complete) structurally depend on the client's
// idle standalone SSE stream staying open. Any intermediary (LB, reverse proxy,
// ToolHive's own proxy) reaps an idle stream on timeout — after which
// elicitation fails (ErrRejected) and server-initiated notifications are
// silently dropped, with no reconnect.
func WithHeartbeatInterval(interval time.Duration) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.heartbeat = interval }
}

// WithDisableLocalhostProtection disables go-sdk's DNS-rebinding/localhost
// protection on the Streamable HTTP transport. go-sdk by default rejects (403)
// requests that arrive on a loopback listener but carry a non-localhost Host
// header; mcp-go had no such protection, so local proxies that set a custom
// Host header must disable it. Pass true to disable the protection (restoring
// mcp-go's behavior); pass false (or omit) to leave go-sdk's default
// (protected) in place.
func WithDisableLocalhostProtection(disable bool) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.disableLocalhostProtection = disable }
}

// WithStateless enables MCP 2026-07-28 stateless Streamable HTTP serving.
// Under go-sdk's stateless mode there is no initialize handshake and no
// Mcp-Session-Id: every POST is dispatched against a fresh, temporary session
// that go-sdk discards once the request completes, and GET/DELETE are
// answered 405 (a stateless server has no stream to open and no session to
// terminate). See ServeHTTP for how this short-circuits the shim's stateful
// session bookkeeping (rehydration routing, local-session validation, DELETE
// handling).
//
// Legacy (<2026-07-28) clients are NOT rejected under stateless: go-sdk still
// answers their requests, just in a degraded, sessionless form — no session
// id is issued, and there is no elicitation, no server->client notifications,
// and no resumability, because none of those have anywhere to go without a
// persistent session/standalone stream. This mode is not Modern-protocol-only;
// it changes how EVERY client (legacy or modern) is served.
//
// A SessionIdManager configured via WithSessionIdManager is inert in this
// mode: go-sdk's stateless path never consults GetSessionID, and there is no
// session ID for Validate/Terminate to act on.
//
// KNOWN LIMITATION — per-identity projection is TOOLS-only under stateless:
// ToolHive's per-session capability projection (SessionWithTools/
// SessionWithResources/SessionWithResourceTemplates/SessionWithPrompts) is
// normally installed by the OnRegisterSession hook, which fires from
// registerAndSync on the initialize/notifications-initialized handshake.
// Stateless serving has no such handshake — every request gets a fresh
// ephemeral session (see bindSessionForDispatch) and registerAndSync never
// runs for it — so OnRegisterSession never fires and that overlay path is
// unavailable. The ONLY per-identity projection seam that survives under
// stateless is the before-list/before-call TOOLS hooks (fireBeforeHooks),
// because the shim fires those directly from sessionDispatchMiddleware ahead
// of every dispatch, independent of registration. mcp-go's Hooks type (which
// this shim mirrors) has no equivalent before-list-resources/
// before-list-prompts/before-read-resource/before-get-prompt seam, so
// resources, resource templates, and prompts are served from the global/
// server-level set under stateless, not projected per identity — the tools
// path is projected; those are not. This is a functional scoping gap (results
// are global/empty, not cross-identity-leaked — isolation is intact) tracked
// as a known limitation to be addressed when per-identity resource/prompt
// projection is needed under stateless serving. No consumer currently wires
// this shim path for stateless projection, so the Hooks API is intentionally
// NOT expanded to cover it yet.
func WithStateless(stateless bool) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.stateless = stateless }
}

// WithSessionIdleTimeout closes a session that has received no POST request for
// timeout, and releases everything this instance holds for it: the go-sdk
// session, its per-session go-sdk server (with its copy of the registered
// tools, resources and prompts), and the shim's own session entry.
//
// Without it, a client that goes away without sending DELETE keeps all of that
// alive until the process exits, so memory grows with every abandoned session.
// Zero (the default) disables the timeout and keeps the previous behavior.
//
// For sessions initialized on this instance the timeout is go-sdk's
// StreamableHTTPOptions.SessionTimeout; sessions rehydrated from another
// replica are reaped by the same rule. As in go-sdk, only POST requests count
// as activity: an open standalone GET stream does not by itself keep a session
// alive, so a client that stays idle longer than the timeout must ping.
//
// Only this instance's copy of the session is released; the SessionIdManager is
// not asked to Terminate it, because in a multi-replica deployment the same
// session may still be in use through another replica. A client that returns
// after its session was reaped here is rehydrated if the SessionIdManager still
// validates the session, and receives 404 otherwise. Callers whose
// SessionIdManager expires sessions after a TTL will usually pass that TTL.
//
// The option has no effect under WithStateless, where every session already
// ends with its request.
func WithSessionIdleTimeout(timeout time.Duration) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.sessionIdleTimeout = timeout }
}

// WithHTTPContextFunc installs a per-request context customizer.
//
// Context values injected here are applied to ALL POSTs, including the
// initialize request (previously the nonce bridge only bridged non-initialize
// POSTs; the contextFunc itself now runs unconditionally on every request).
// This is harmless/desired but observable: an initialize handler that reads a
// context value populated by contextFunc will now see it.
func WithHTTPContextFunc(fn HTTPContextFunc) StreamableHTTPOption {
	return func(s *StreamableHTTPServer) { s.contextFunc = fn }
}

// build constructs the go-sdk StreamableHTTPHandler. It is idempotent (once).
//
// Decision (issue #156, item U4): JSONResponse is ON by design and is NOT
// configurable. mcp-go's server replied to POSTs with application/json, and
// ToolHive callers json.Decode the response body, so the handler must keep
// replying with application/json rather than text/event-stream.
//
// Consequence for elicitation (and any server->client request made during
// request handling, e.g. sampling): under JSONResponse the go-sdk cannot
// inline a server->client request on the POST response stream, so it routes
// such messages to the standalone SSE stream (the "" stream) — see
// streamable.go's streamableServerConn.Write: when c.jsonResponse is set and
// the message is not a response, relatedRequest is reset to the empty id,
// which selects c.streams[""]. If no standalone SSE stream exists (the client
// never opened one), that stream is nil and the write is rejected
// (ErrRejected: "write to closed stream"), so the server's Elicit call fails.
//
// The shim client defaults DisableStandaloneSSE to
// !ContinuousListening(), i.e. the standalone SSE stream is OFF by default.
// For elicitation to work the client MUST open the standalone SSE stream via
// transport.WithContinuousListening() (and install an elicitation handler via
// client.WithElicitationHandler). See TestElicitation_DefaultConfig for the
// runtime verification of this contract.
func (s *StreamableHTTPServer) build() {
	s.once.Do(func() {
		var gen func() string
		// Belt-and-suspenders: under Stateless, go-sdk's serveStateless never
		// calls GetSessionID (see WithStateless), so installing the manager's
		// Generate here would be dead code at best; omitting it makes that
		// explicit and guarantees the manager is never invoked in this mode.
		if s.sessionIDMgr != nil && !s.stateless {
			gen = s.sessionIDMgr.Generate
		}
		// Validate the server configuration once up-front so a bad registration
		// surfaces as a clean 500 rather than a per-request nil.
		if _, err := s.mcp.buildServer(gen, s.stateless); err != nil {
			s.buildErr = err
			return
		}
		// JSONResponse makes the handler reply with application/json rather than
		// text/event-stream for request/response exchanges, matching mcp-go's
		// server so callers that json.Decode the response body keep working.
		opts := &gosdk.StreamableHTTPOptions{
			JSONResponse: true,
			// DisableLocalhostProtection propagates the option to go-sdk. It
			// defaults to false (protection enabled, matching go-sdk's safe
			// default); set it via WithDisableLocalhostProtection to turn the
			// protection off, restoring mcp-go's acceptance of local proxies
			// with custom Host headers.
			DisableLocalhostProtection: s.disableLocalhostProtection,
			// Stateless propagates MCP 2026-07-28 stateless serving to go-sdk.
			// See WithStateless.
			Stateless: s.stateless,
			// SessionTimeout closes idle local sessions; the shim's own entry
			// follows when the go-sdk session ends (forgetWhenClosed). See
			// WithSessionIdleTimeout.
			SessionTimeout: s.sessionIdleTimeout,
		}
		// A fresh go-sdk server per client session lets each session carry its own
		// tool/resource overlay (mcp-go's per-session projection), synced by the
		// registration middleware buildServer installs. The heartbeat keep-alive
		// is applied at the HTTP layer (keepAliveWriter, see WithHeartbeatInterval),
		// not through go-sdk's active KeepAlive.
		s.handler = gosdk.NewStreamableHTTPHandler(s.mcp.getServerFunc(gen, s.stateless), opts)
	})
}

// ServeHTTP implements http.Handler.
//
//nolint:gocyclo // pre-dispatch gate adds one branch to an already at-limit dispatch function.
func (s *StreamableHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.build()
	if s.buildErr != nil {
		http.Error(w, fmt.Sprintf("building server: %v", s.buildErr), http.StatusInternalServerError)
		return
	}
	// Wrap the GET stream with the passive keep-alive before either dispatch
	// branch (local handler or serveRehydrated) so both are covered. The wrap is
	// pure observation; stopKA is the single authoritative teardown and must run
	// on every return path, hence the defer here at the top.
	w, stopKA := s.wrapKeepAlive(w, r)
	defer stopKA()
	ensureAcceptMediaTypes(r)
	if s.contextFunc != nil {
		r = r.WithContext(s.contextFunc(r.Context(), r))
	}
	// Pre-dispatch denial gate. Placement is deliberate:
	//   (a) AFTER contextFunc, so a gate that reads context injected via the
	//       shim option (identity, parsed request) sees it;
	//   (b) BEFORE the nonce bridge, so a denied request never registers a
	//       pending per-request context entry;
	//   (c) BEFORE both dispatch branches — the local go-sdk handler AND the
	//       cross-replica serveRehydrated path — so multi-replica deployments
	//       are gated identically;
	//   (d) BEFORE session-ID validation (403-before-404): a denial is
	//       determinable without session state, so a denied call with a stale,
	//       foreign, or terminated session ID receives the denial rather than a
	//       404, matching hosts whose authorization sits outside the SDK.
	if s.denied(w, r) {
		return
	}
	// Bridge per-request context values into the handler. go-sdk does not
	// propagate the per-POST request context into handlers for existing
	// sessions (it handles messages on the session's connection goroutine using
	// the initialize-time context), so values added by contextFunc (identity,
	// audit BackendInfo, telemetry) would be lost. Store the request context
	// keyed by a per-POST nonce and stamp the nonce as a header; the dispatch
	// middleware reads it back via req.GetExtra().Header to bridge the values.
	// Keying by nonce (not session ID) avoids the race where concurrent POSTs
	// on the same session clobber each other's context (issue #156, item U3).
	// The initialize POST (no session yet) is bridged too, and must stay so:
	// WithInstructionsFunc reads the caller's identity from the bridged
	// context when it computes the initialize (and server/discover) result.
	nonce := crand.Text()
	s.mcp.setPendingRequestContext(r.Context(), nonce)
	r.Header.Set(reqNonceHeader, nonce)
	// KNOWN LIMITATION (issue #156, finding 6): the bridge is only guaranteed
	// while this ServeHTTP is still running, because the deferred clear below
	// drops the entry as soon as it returns. Two cases:
	//
	//   - Notification-only POSTs (e.g. notifications/initialized,
	//     notifications/cancelled) are acknowledged with an immediate 202 before
	//     the session goroutine dispatches the message, so the clear can run
	//     before the dispatch middleware looks up the nonce. Per-request context
	//     values are then silently absent for notification handling. There is no
	//     cross-request bleed (the entry is keyed by a unique nonce); the bridge
	//     is best-effort for notifications.
	//   - Request/response calls (tools/call, tools/list, ...) normally block in
	//     servePOST until the response is ready, but go-sdk returns from servePOST
	//     as soon as the client's context is cancelled (hangResponse) while the
	//     queued message stays queued. If the entry is gone when such a request
	//     is dispatched, the dispatch middleware refuses it instead of running it
	//     on the session's base context (see sessionDispatchMiddleware).
	//
	// A proper fix awaits go-sdk per-request context propagation (upstream ask).
	defer s.mcp.clearPendingRequestContext(nonce)

	// Stateless short-circuit. The identity contextFunc, the denial gate, and
	// the nonce bridge above have already run, so per-identity projection and
	// authz still apply; everything below this point is stateful-only session
	// bookkeeping (DELETE handling, cross-replica rehydration routing,
	// local-session revalidation) that does not apply here. go-sdk's
	// serveStateless builds a brand-new temporary session per POST (never
	// consulting Mcp-Session-Id or a SessionIdManager) and answers GET/DELETE
	// with 405, so any Mcp-Session-Id a client sends on a stateless request is
	// simply ignored — matching go-sdk, and skipping this session machinery
	// entirely is what makes that safe (see contextWithSession/
	// bindEphemeralSession in session.go for the per-request isolation this
	// depends on).
	//
	// Stateless mode also cannot hit the abandoned-request race above:
	// serveStateless defers session.Close(), which waits for in-flight requests
	// and rejects new ones, and all of that finishes inside s.handler.ServeHTTP,
	// before the deferred nonce clear runs.
	if s.stateless {
		s.handler.ServeHTTP(w, r)
		return
	}

	// DELETE terminates the session (stateful only). mcp-go answered 200 and drove the supplied
	// SessionIdManager's Terminate; go-sdk answers 204 and manages its own session
	// map. Rewrite the status to 200 for compatibility and forward the termination
	// to the manager so ToolHive's session storage is cleaned up in lockstep.
	if r.Method == http.MethodDelete {
		sid := r.Header.Get("Mcp-Session-Id")
		s.deleteRehydrated(sid)
		s.mcp.forgetSession(sid)
		rw := &statusRewriter{ResponseWriter: w, from: http.StatusNoContent, to: http.StatusOK}
		s.handler.ServeHTTP(rw, r)
		if s.sessionIDMgr != nil && sid != "" {
			_, _ = s.sessionIDMgr.Terminate(sid)
		}
		return
	}

	// Cross-replica routing (stateful only; unreachable when s.stateless, which
	// returns above). A request carrying a session ID that was NOT
	// initialized on this instance (its initialize handshake happened on another
	// replica) cannot be served by the go-sdk StreamableHTTPHandler, which 404s
	// any session ID it did not create. Validate it against the shared
	// SessionIdManager and, if valid, rehydrate a local session for it.
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" && s.sessionIDMgr != nil && !s.mcp.isLocalSession(sid) {
		s.serveRehydrated(w, r, sid)
		return
	}

	// Local-session validation (stateful only; unreachable when s.stateless,
	// which returns above) (issue #156, item U5): a session initialized on
	// THIS instance is trusted by the local go-sdk handler, but mcp-go validated
	// every request. When a shared SessionIdManager is configured, validate local
	// sessions on every request too, so a session terminated in the shared store
	// (e.g. via a DELETE on another replica) is rejected here and its local
	// bookkeeping dropped, rather than being served forever from the local
	// handler. The single-replica fast-path (no manager) is preserved: there is
	// nothing to validate against, so local sessions route straight through.
	//
	// Transient Validate errors (issue #156, finding 3): a Validate error that is
	// NOT a genuine termination (e.g. a Redis blip) must NOT drop local state. If
	// we called forgetSession here, the live go-sdk session would remain in the
	// handler's map while the local marker is gone → the client's retry takes the
	// !isLocalSession branch → serveRehydrated builds a SECOND go-sdk session with
	// the same ID → split-brain (two live sessions, one ID, one pod; the standalone
	// GET stream stays on the old one). So on a non-terminated Validate error we
	// only reject THIS request (503, retry-able) and leave the local session
	// intact; if the shared store recovers, the next Validate succeeds and the
	// request is served normally. Only a genuine termination (isTerminated) drops
	// local bookkeeping.
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" && s.sessionIDMgr != nil && s.mcp.isLocalSession(sid) {
		isTerminated, err := s.sessionIDMgr.Validate(sid)
		if err != nil {
			if isTerminated {
				// Genuinely terminated: drop local bookkeeping so a later request
				// with the same ID is not mistaken for a live local session, and
				// close the go-sdk session, which this request never reaches.
				s.mcp.terminateSession(sid)
				s.deleteRehydrated(sid)
				http.Error(w, "Session terminated", http.StatusNotFound)
				return
			}
			// Transient error (e.g. shared-store blip): reject this request
			// without dropping local state. The local go-sdk session stays
			// alive; the client retries and, once Validate succeeds again, is
			// served normally rather than routed through rehydration.
			//
			// Compat note: mcp-go returned 404 on ANY Validate error; the shim
			// returns 503 on a non-terminated (transient) error and reserves
			// 404 for genuine termination. 503 is NOT mapped by the client
			// classifier (errors.Is(err, ErrSessionTerminated) is false), so a
			// caller that keyed re-initialization off mcp-go's 404 →
			// ErrSessionTerminated path won't re-init on a transient blip — it
			// sees a generic retryable error. This is intentional (not dropping
			// local state avoids the split-brain this PR guards against), but
			// callers relying on that path should be aware of the divergence.
			http.Error(w, "session validation unavailable", http.StatusServiceUnavailable)
			return
		}
		if isTerminated {
			s.mcp.terminateSession(sid)
			s.deleteRehydrated(sid)
			http.Error(w, "Session terminated", http.StatusNotFound)
			return
		}
	}

	s.handler.ServeHTTP(w, r)
}

// wrapKeepAlive wraps w with the passive SSE keep-alive for GET requests when a
// heartbeat interval is configured. All other requests (POST/DELETE, or the
// heartbeat disabled) pass through unchanged with a no-op stop. Keeping the
// method gate here — rather than a branch in ServeHTTP — holds the gocyclo
// budget flat and keeps the keep-alive logic in one place. POST is doubly
// safe: it is excluded here by method, and even if wrapped the Content-Type
// gate (application/json under JSONResponse) would keep the ticker off.
func (s *StreamableHTTPServer) wrapKeepAlive(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, func()) {
	// Under Stateless, go-sdk answers every GET with 405 (no session, no
	// stream to keep alive), so the keep-alive is never legitimate here
	// regardless of method; excluding it explicitly avoids wrapping a
	// ResponseWriter that will only ever carry an error body.
	if r.Method != http.MethodGet || s.heartbeat <= 0 || s.stateless {
		return w, func() {}
	}
	k := newKeepAliveWriter(w, s.heartbeat, s.mcp.logger)
	return k, k.stopKeepAlive
}

// serveRehydrated routes a request for a session created on another replica.
// It validates the session ID against the shared SessionIdManager and serves it
// through a locally-reconstructed session, matching mcp-go's behavior where any
// replica sharing the manager's backing store accepts the session.
func (s *StreamableHTTPServer) serveRehydrated(w http.ResponseWriter, r *http.Request, sid string) {
	// Validate on EVERY request (as mcp-go does), not just on cache miss. This is
	// what implements lazy eviction: a session terminated on another replica is
	// marked terminated in the shared store, and the next request here must reject
	// it and drop any locally-cached reconstruction rather than serving it.
	isTerminated, err := s.sessionIDMgr.Validate(sid)
	if err != nil {
		if isTerminated {
			s.deleteRehydrated(sid)
			http.Error(w, "Session terminated", http.StatusNotFound)
			return
		}
		// Distinguish a transient store error from a genuinely unknown session.
		// If we have a cached reconstruction, the session WAS valid — the error is
		// likely transient (e.g. a Redis blip), so preserve the cache and return
		// 503 (retry-able), matching the local-session path (issue #156, finding
		// 3). A 404 here would signal hard termination and cause the client to
		// re-initialize. If we have NO cached reconstruction, the session was
		// never seen by this replica — the error is "not found", and 404 is the
		// correct response (not a transient issue with a known session).
		if s.getRehydrated(sid) != nil {
			http.Error(w, "session validation unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "Invalid session ID", http.StatusNotFound)
		return
	}
	if isTerminated {
		s.deleteRehydrated(sid)
		http.Error(w, "Session terminated", http.StatusNotFound)
		return
	}

	rt := s.getRehydrated(sid)
	if rt == nil {
		rt, err = s.rehydrate(r, sid)
		if err != nil {
			if s.mcp.logger != nil {
				s.mcp.logger.Error("rehydrating cross-replica session", "session_id", sid, "error", err)
			}
			http.Error(w, "failed to rehydrate session", http.StatusInternalServerError)
			return
		}
	}
	if r.Method == http.MethodPost {
		rt.idle.beginPOST()
		defer rt.idle.endPOST()
	}
	rt.transport.ServeHTTP(w, r)
}

// getRehydrated returns the reconstructed session for sid, or nil.
func (s *StreamableHTTPServer) getRehydrated(sid string) *rehydratedSession {
	s.rehydratedMu.Lock()
	defer s.rehydratedMu.Unlock()
	return s.rehydrated[sid]
}

// deleteRehydrated closes and drops a reconstructed session, if present.
func (s *StreamableHTTPServer) deleteRehydrated(sid string) {
	if sid == "" {
		return
	}
	s.rehydratedMu.Lock()
	rt := s.rehydrated[sid]
	delete(s.rehydrated, sid)
	s.rehydratedMu.Unlock()
	if rt != nil {
		rt.idle.stop()
		_ = rt.session.Close()
	}
}

// reapRehydrated closes a reconstructed session whose idle timeout fired and
// drops it from the cache, unless the cache already holds a different session
// for sid. Closing the go-sdk session also releases the shim's entry for it
// (forgetWhenClosed).
func (s *StreamableHTTPServer) reapRehydrated(sid string, rt *rehydratedSession) {
	s.rehydratedMu.Lock()
	if s.rehydrated[sid] == rt {
		delete(s.rehydrated, sid)
	}
	s.rehydratedMu.Unlock()
	rt.idle.stop()
	_ = rt.session.Close()
}

// rehydrate reconstructs a session that was created on another replica: it
// builds a fresh per-session go-sdk server (carrying this instance's tools plus
// the before-hook lazy-injection path), connects a StreamableServerTransport
// seeded with an already-initialized state (so it accepts non-initialize
// requests and can perform server->client calls such as elicitation), binds the
// clientSession so the before-hooks can reconcile the per-session overlay, and
// caches it keyed by session ID.
//
// Scalability note: rehydrate holds rehydratedMu across buildServer + Connect.
// buildServer copies the tool/resource/prompt maps under s.mu (quick), but
// Connect can block on transport setup, so concurrent rehydrate calls for
// DIFFERENT session IDs serialize on this lock. The double-check at the top
// makes same-sid serialization correct/desired; the cross-sid serialization is
// the incidental cost. Low impact in practice (cross-replica rehydration is
// rare and the first request per sid is the only one that builds), so not worth
// restructuring now — but if rehydration volume ever rises, building the session
// outside the lock and only inserting under it would remove the serialization.
func (s *StreamableHTTPServer) rehydrate(r *http.Request, sid string) (*rehydratedSession, error) {
	s.rehydratedMu.Lock()
	defer s.rehydratedMu.Unlock()
	// Double-check under the lock in case a concurrent request rehydrated first.
	if rt, ok := s.rehydrated[sid]; ok {
		return rt, nil
	}

	// Rehydration only ever runs on the stateful path (ServeHTTP's stateless
	// short-circuit returns before serveRehydrated could be reached), and the
	// reconstructed session below is deliberately a full, stateful session
	// (seeded state, resumable), so this is never stateless.
	srv, err := s.mcp.buildServer(nil, false)
	if err != nil {
		return nil, err
	}

	protocolVersion := r.Header.Get(mcpProtocolVersionHeader)
	if protocolVersion == "" {
		protocolVersion = defaultRehydratedProtocolVersion
	}

	transport := &gosdk.StreamableServerTransport{SessionID: sid, Stateless: false}
	state := &gosdk.ServerSessionState{
		InitializeParams: &gosdk.InitializeParams{
			ProtocolVersion: protocolVersion,
			// Seed the elicitation capability so a server->client elicitation on a
			// rehydrated session passes go-sdk's capability gate. A stateless
			// session cannot do this; this is what proves the rehydrated session is
			// a full, stateful session.
			Capabilities: &gosdk.ClientCapabilities{Elicitation: &gosdk.ElicitationCapabilities{}},
		},
		InitializedParams: &gosdk.InitializedParams{},
		LogLevel:          "info",
	}
	// Detach from the request context: this session outlives the request that
	// created it (subsequent requests on other HTTP connections reuse it).
	session, err := srv.Connect(context.WithoutCancel(r.Context()), transport, &gosdk.ServerSessionOptions{State: state})
	if err != nil {
		return nil, err
	}
	s.mcp.bindRehydratedSession(sid, session, srv)

	rt := &rehydratedSession{transport: transport, session: session}
	rt.idle = newIdleTimer(s.sessionIdleTimeout, func() { s.reapRehydrated(sid, rt) })
	if s.rehydrated == nil {
		s.rehydrated = make(map[string]*rehydratedSession)
	}
	s.rehydrated[sid] = rt
	return rt, nil
}

// statusRewriter is an http.ResponseWriter that rewrites a single status code on
// WriteHeader (used to translate go-sdk's 204 DELETE response to mcp-go's 200).
type statusRewriter struct {
	http.ResponseWriter
	from, to int
}

func (s *statusRewriter) WriteHeader(code int) {
	if code == s.from {
		code = s.to
	}
	s.ResponseWriter.WriteHeader(code)
}

// Start serves on addr until Shutdown is called.
func (s *StreamableHTTPServer) Start(addr string) error {
	mux := http.NewServeMux()
	mux.Handle(s.endpointPath, s)
	s.httpSrv = &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	return s.httpSrv.ListenAndServe()
}

// Shutdown gracefully stops the HTTP server.
func (s *StreamableHTTPServer) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

// --- SSE -------------------------------------------------------------------

// SSEOption configures an SSEServer.
type SSEOption func(*SSEServer)

// SSEServer serves the MCP server over the (legacy) SSE transport.
type SSEServer struct {
	mcp             *MCPServer
	sseEndpoint     string
	messageEndpoint string

	once     sync.Once
	handler  http.Handler
	buildErr error
	httpSrv  *http.Server
}

// NewSSEServer creates an SSE server for the MCP server.
func NewSSEServer(server *MCPServer, opts ...SSEOption) *SSEServer {
	s := &SSEServer{mcp: server, sseEndpoint: "/sse", messageEndpoint: "/message"}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// WithSSEEndpoint sets the SSE endpoint path.
func WithSSEEndpoint(endpoint string) SSEOption {
	return func(s *SSEServer) { s.sseEndpoint = endpoint }
}

// WithMessageEndpoint sets the message endpoint path.
func WithMessageEndpoint(endpoint string) SSEOption {
	return func(s *SSEServer) { s.messageEndpoint = endpoint }
}

func (s *SSEServer) build() {
	s.once.Do(func() {
		// The (legacy) SSE transport has no stateless mode of its own.
		if _, err := s.mcp.buildServer(nil, false); err != nil {
			s.buildErr = err
			return
		}
		s.handler = gosdk.NewSSEHandler(s.mcp.getServerFunc(nil, false), nil)
	})
}

// ServeHTTP implements http.Handler.
func (s *SSEServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.build()
	if s.buildErr != nil {
		http.Error(w, fmt.Sprintf("building server: %v", s.buildErr), http.StatusInternalServerError)
		return
	}
	ensureAcceptMediaTypes(r)
	// mcp-go advertised a distinct message endpoint for client POSTs, whereas
	// go-sdk derives the endpoint it advertises in the SSE "endpoint" event from
	// the SSE (GET) request's own path plus a sessionid query. Rewrite the GET
	// request path to the configured message endpoint so the advertised POST
	// target matches mcp-go's split-path model (and any middleware mounted on the
	// message path). The stream itself is already served on this connection, so
	// the path change only affects the advertised endpoint. POSTs are dispatched
	// by sessionid and are path-independent.
	if r.Method == http.MethodGet && s.messageEndpoint != "" && r.URL.Path != s.messageEndpoint {
		r = r.Clone(r.Context())
		r.URL.Path = s.messageEndpoint
	}
	s.handler.ServeHTTP(w, r)
}

// SSEHandler returns the http.Handler for the SSE (stream) endpoint. It mirrors
// mcp-go's SSEServer.SSEHandler, allowing the endpoint to be mounted on a custom
// router.
//
// go-sdk backing and limitation: the go-sdk serves SSE and message delivery
// through a single unified handler keyed off the request method and a session
// query parameter, whereas mcp-go splits them across two paths. Both SSEHandler
// and MessageHandler therefore return the same underlying go-sdk handler; when
// mounting them on separate paths, mount both under a common base path so the
// go-sdk handler can correlate the stream and its message posts.
func (s *SSEServer) SSEHandler() http.Handler {
	return http.HandlerFunc(s.ServeHTTP)
}

// MessageHandler returns the http.Handler for the message (POST) endpoint. See
// SSEHandler for the go-sdk backing and the shared-handler limitation.
func (s *SSEServer) MessageHandler() http.Handler {
	return http.HandlerFunc(s.ServeHTTP)
}

// Start serves on addr until Shutdown is called.
func (s *SSEServer) Start(addr string) error {
	s.httpSrv = &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	return s.httpSrv.ListenAndServe()
}

// Shutdown gracefully stops the HTTP server.
func (s *SSEServer) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}
