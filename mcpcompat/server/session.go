// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/url"
	"sync"
	"sync/atomic"

	gosdk "github.com/modelcontextprotocol/go-sdk/mcp"

	mcp "github.com/stacklok/toolhive-core/mcpcompat/mcp"
)

// ClientSession represents an active client session. It mirrors mcp-go's
// server.ClientSession.
type ClientSession interface {
	// Initialize marks the session as fully initialized.
	Initialize()
	// Initialized reports whether the session is ready for notifications.
	Initialized() bool
	// NotificationChannel provides a channel for sending notifications to the client.
	NotificationChannel() chan<- mcp.JSONRPCNotification
	// SessionID uniquely identifies the session.
	SessionID() string
}

// SessionWithTools is a ClientSession that carries per-session tools. ToolHive's
// vMCP layer uses this to project a per-session tool set.
//
// Overlays set here are stored and reconciled onto the session's live go-sdk
// server (syncSessionTools) once a server is bound to the session (at
// registration, or immediately if already bound): added tools are registered
// via srv.AddTool and removed tools via srv.RemoveTools, which also drives
// go-sdk's automatic notifications/tools/list_changed emission when
// WithToolCapabilities(true) is set. So per-session tool changes take effect
// on an already-connected session at runtime.
type SessionWithTools interface {
	ClientSession
	// GetSessionTools returns the session's tools. Thread-safe.
	GetSessionTools() map[string]ServerTool
	// SetSessionTools sets the session's tools. Thread-safe.
	SetSessionTools(tools map[string]ServerTool)
}

// SessionWithResources is a ClientSession that carries per-session resources.
type SessionWithResources interface {
	ClientSession
	// GetSessionResources returns the session's resources. Thread-safe.
	GetSessionResources() map[string]ServerResource
	// SetSessionResources sets the session's resources. Thread-safe.
	SetSessionResources(resources map[string]ServerResource)
}

// SessionWithResourceTemplates is a ClientSession that carries per-session
// resource templates. ToolHive's vMCP layer uses this to project a per-session
// set of resource templates (resources/templates/list) whose URIs are served
// by the template handler on resources/read.
type SessionWithResourceTemplates interface {
	ClientSession
	// GetSessionResourceTemplates returns the session's resource templates. Thread-safe.
	GetSessionResourceTemplates() map[string]ServerResourceTemplate
	// SetSessionResourceTemplates sets the session's resource templates. Thread-safe.
	SetSessionResourceTemplates(templates map[string]ServerResourceTemplate)
}

// SessionWithPrompts is a ClientSession that carries per-session prompts.
type SessionWithPrompts interface {
	ClientSession
	// GetSessionPrompts returns the session's prompts. Thread-safe.
	GetSessionPrompts() map[string]ServerPrompt
	// SetSessionPrompts sets the session's prompts. Thread-safe.
	SetSessionPrompts(prompts map[string]ServerPrompt)
}

// SessionIdManager governs MCP session ID lifecycle. It mirrors mcp-go's
// server.SessionIdManager so ToolHive's implementation can be supplied via
// WithSessionIdManager.
type SessionIdManager interface {
	// Generate returns a new session ID.
	Generate() string
	// Validate reports whether a session ID is valid; isTerminated is true if
	// the ID is valid but belongs to a terminated session.
	Validate(sessionID string) (isTerminated bool, err error)
	// Terminate marks a session ID terminated; isNotAllowed is true if policy
	// prevents client termination.
	Terminate(sessionID string) (isNotAllowed bool, err error)
}

// clientSession is the concrete ClientSession backed by a go-sdk ServerSession.
type clientSession struct {
	id          string
	initialized atomic.Bool
	registered  atomic.Bool
	notifCh     chan mcp.JSONRPCNotification
	// notifClose guards against double-close of notifCh: sessionFor can re-create
	// an entry for the same ID after forgetSession closed the channel, so a plain
	// close would panic on the second forgetSession. The once ensures only the
	// first forgetSession closes it.
	notifClose sync.Once
	goSession  atomic.Pointer[gosdk.ServerSession]
	// initializedOn is the go-sdk session on which this instance observed the
	// client's initialize handshake (set by registerAndSync). The declared
	// client capabilities are reported as known only while it is the session
	// currently bound in goSession; see DeclaredClientCapabilities.
	initializedOn atomic.Pointer[gosdk.ServerSession]
	// negotiated is the protocol version go-sdk answered this instance's
	// initialize with, and the go-sdk session that answered it (set by
	// recordNegotiatedProtocolVersion); see NegotiatedProtocolVersion.
	negotiated atomic.Pointer[negotiatedProtocolVersion]

	// owner and boundServer are set when the session's go-sdk server is bound
	// (at registration). They let SetSessionTools/SetSessionResources/
	// SetSessionPrompts reconcile the per-session overlay onto the live go-sdk
	// server at runtime.
	//
	// owner is an atomic.Pointer (not a plain field) because SetSessionTools/
	// SetSessionResources/SetSessionPrompts may run from any goroutine (test
	// code, before-hooks on a live request) concurrently with registerAndSync/
	// bindRehydratedSession, which set owner on the session's connection
	// goroutine. boundServer uses the same atomic pattern for the same reason.
	owner       atomic.Pointer[MCPServer]
	boundServer atomic.Pointer[gosdk.Server]

	mu                sync.RWMutex
	tools             map[string]ServerTool
	resources         map[string]ServerResource
	resourceTemplates map[string]ServerResourceTemplate
	prompts           map[string]ServerPrompt
	// sdkToolNames, sdkResourceURIs, sdkResourceTemplateURIs, and sdkPromptNames
	// track the entries this session has added to its go-sdk server, so a later
	// SetSession* call can remove the ones that went away.
	sdkToolNames            map[string]struct{}
	sdkResourceURIs         map[string]struct{}
	sdkResourceTemplateURIs map[string]struct{}
	sdkPromptNames          map[string]struct{}
}

func newClientSession(id string) *clientSession {
	cs := &clientSession{
		id:      id,
		notifCh: make(chan mcp.JSONRPCNotification, 64),
	}
	// Drain the notification channel to avoid blocking senders. Forwarding
	// server-initiated notifications onto the go-sdk session is a known gap.
	go func() {
		for range cs.notifCh { //nolint:revive // intentional drain
		}
	}()
	return cs
}

func (c *clientSession) SessionID() string { return c.id }

func (c *clientSession) Initialize() { c.initialized.Store(true) }

func (c *clientSession) Initialized() bool { return c.initialized.Load() }

func (c *clientSession) NotificationChannel() chan<- mcp.JSONRPCNotification { return c.notifCh }

func (c *clientSession) GetSessionTools() map[string]ServerTool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]ServerTool, len(c.tools))
	for k, v := range c.tools {
		out[k] = v
	}
	return out
}

func (c *clientSession) SetSessionTools(tools map[string]ServerTool) {
	c.mu.Lock()
	c.tools = make(map[string]ServerTool, len(tools))
	for k, v := range tools {
		c.tools[k] = v
	}
	c.mu.Unlock()
	// Reconcile the overlay onto the live go-sdk server if one is bound.
	if srv := c.boundServer.Load(); srv != nil {
		if owner := c.owner.Load(); owner != nil {
			owner.syncSessionTools(srv, c)
		}
	}
}

func (c *clientSession) GetSessionResources() map[string]ServerResource {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]ServerResource, len(c.resources))
	for k, v := range c.resources {
		out[k] = v
	}
	return out
}

func (c *clientSession) SetSessionResources(resources map[string]ServerResource) {
	c.mu.Lock()
	c.resources = make(map[string]ServerResource, len(resources))
	for k, v := range resources {
		c.resources[k] = v
	}
	c.mu.Unlock()
	if srv := c.boundServer.Load(); srv != nil {
		if owner := c.owner.Load(); owner != nil {
			owner.syncSessionResources(srv, c)
		}
	}
}

func (c *clientSession) GetSessionResourceTemplates() map[string]ServerResourceTemplate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]ServerResourceTemplate, len(c.resourceTemplates))
	for k, v := range c.resourceTemplates {
		out[k] = v
	}
	return out
}

func (c *clientSession) SetSessionResourceTemplates(templates map[string]ServerResourceTemplate) {
	c.mu.Lock()
	c.resourceTemplates = make(map[string]ServerResourceTemplate, len(templates))
	for k, v := range templates {
		c.resourceTemplates[k] = v
	}
	c.mu.Unlock()
	if srv := c.boundServer.Load(); srv != nil {
		if owner := c.owner.Load(); owner != nil {
			owner.syncSessionResourceTemplates(srv, c)
		}
	}
}

func (c *clientSession) GetSessionPrompts() map[string]ServerPrompt {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]ServerPrompt, len(c.prompts))
	for k, v := range c.prompts {
		out[k] = v
	}
	return out
}

func (c *clientSession) SetSessionPrompts(prompts map[string]ServerPrompt) {
	c.mu.Lock()
	c.prompts = make(map[string]ServerPrompt, len(prompts))
	for k, v := range prompts {
		c.prompts[k] = v
	}
	c.mu.Unlock()
	if srv := c.boundServer.Load(); srv != nil {
		if owner := c.owner.Load(); owner != nil {
			owner.syncSessionPrompts(srv, c)
		}
	}
}

// sessionContextKey is the context key under which the ClientSession is stored.
type sessionContextKey struct{}

// contextWithSession looks up (or creates) the clientSession for the given
// go-sdk ServerSession and stores it in the context.
//
// SECURITY: a stateless temp session (go-sdk's serveStateless creates one per
// POST, with ID()=="" — the legacy-id compatibility path that would give it a
// non-empty ID is off by default) must NEVER be looked up or created here.
// sessionFor keys its registry by session ID, so calling it with "" would
// LoadOrStore ONE shared clientSession for every concurrent stateless request,
// regardless of caller identity — a cross-identity tool/resource/prompt
// disclosure. The dispatch middleware (sessionDispatchMiddleware ->
// bindEphemeralSession) already binds THIS request's own ephemeral
// ClientSession into ctx before any handler that calls this function runs, so
// returning ctx unchanged for ss.ID()=="" preserves that per-request binding
// rather than clobbering it with a shared one.
func (s *MCPServer) contextWithSession(ctx context.Context, ss *gosdk.ServerSession) context.Context {
	if ss == nil {
		return ctx
	}
	if ss.ID() == "" {
		return ctx
	}
	cs := s.bindSession(ss.ID(), ss)
	return context.WithValue(ctx, sessionContextKey{}, ClientSession(cs))
}

// bindSession returns the clientSession registered for id, bound to the go-sdk
// session ss, creating the entry if needed. The first time an entry is bound to
// a given go-sdk session, a watcher is started that drops the entry once that
// session ends (see forgetWhenClosed), so the registry follows the go-sdk
// session lifecycle whatever ends it.
func (s *MCPServer) bindSession(id string, ss *gosdk.ServerSession) *clientSession {
	// Fast path: every request on an established session arrives here with the
	// same go-sdk session already bound.
	if v, ok := s.sessions.Load(id); ok {
		if cs := v.(*clientSession); cs.goSession.Load() == ss {
			return cs
		}
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	cs := s.sessionFor(id)
	if cs.goSession.Swap(ss) != ss {
		go s.forgetWhenClosed(id, ss)
	}
	return cs
}

// forgetWhenClosed waits for the go-sdk session ss to end and then drops the
// local bookkeeping for id, unless the entry has meanwhile been bound to a
// newer go-sdk session (for example one rehydrated for the same ID after ss was
// reaped). It is what reclaims a session the go-sdk closes on its own, such as
// one reaped by the idle timeout (WithSessionIdleTimeout): those closes never
// pass through forgetSession.
func (s *MCPServer) forgetWhenClosed(id string, ss *gosdk.ServerSession) {
	_ = ss.Wait()
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	v, ok := s.sessions.Load(id)
	if !ok || v.(*clientSession).goSession.Load() != ss {
		return
	}
	s.forgetSessionLocked(id)
}

// sessionFor returns the registered clientSession for id, creating it if
// needed. Callers must never pass "": contextWithSession diverts the
// stateless (ss.ID()=="") case before it can reach here, and
// bindEphemeralSession constructs its per-request ephemeral session directly
// via newClientSession rather than through this shared registry, so a
// ""-keyed entry — and the cross-identity bleed a shared one would cause — is
// never created.
func (s *MCPServer) sessionFor(id string) *clientSession {
	if v, ok := s.sessions.Load(id); ok {
		return v.(*clientSession)
	}
	cs := newClientSession(id)
	actual, _ := s.sessions.LoadOrStore(id, cs)
	return actual.(*clientSession)
}

// bindEphemeralSession binds a per-request ClientSession for a stateless temp
// session (go-sdk's serveStateless creates one, with ID()=="", for every POST)
// into ctx, WITHOUT registering it in s.sessions (see contextWithSession):
// each stateless POST gets its own throwaway clientSession, scoped to this
// dispatch only, so concurrent requests from different identities never share
// state.
//
// The returned cleanup MUST be invoked (via defer) once this dispatch
// returns. newClientSession starts a goroutine that drains the session's
// notification channel for the session's lifetime; because this ephemeral
// session is never registered, forgetSession never runs for it, so the
// returned cleanup is the only thing that closes the channel and lets that
// goroutine exit. Without it, every stateless POST would leak one goroutine.
func (s *MCPServer) bindEphemeralSession(
	ctx context.Context, ss *gosdk.ServerSession, srv *gosdk.Server,
) (context.Context, func()) {
	cs := newClientSession("")
	cs.goSession.Store(ss)
	cs.owner.Store(s)
	cs.boundServer.Store(srv)
	cs.Initialize()
	ctx = context.WithValue(ctx, sessionContextKey{}, ClientSession(cs))
	return ctx, func() { cs.notifClose.Do(func() { close(cs.notifCh) }) }
}

// registerAndSync registers the session for the given go-sdk ServerSession,
// firing the OnRegisterSession hooks exactly once and then reconciling any
// per-session tool/resource/prompt overlay the hooks installed onto srv (the go-sdk
// server bound to this session). It is invoked from the initialize dispatch
// middleware (matching mcp-go's on-initialize timing) and, defensively, from the
// InitializedHandler; the once-guard makes the second call a cheap no-op.
//
// NOTE(stateless-projection): this is also the ONLY path that fires
// OnRegisterSession, which is where SessionWithResources/
// SessionWithResourceTemplates/SessionWithPrompts overlays are normally
// installed. sessionDispatchMiddleware (server.go) never calls this function
// under stateless (it skips the call outright when stateless is true, and
// separately this function no-ops for any ss.ID()==""), so under stateless
// those three overlays are never installed and resources/resource-templates/
// prompts are served from the global/server-level set rather than projected
// per identity. Tools are the one exception: fireBeforeHooks (server.go)
// fires the before-list/before-call TOOLS hooks directly from the dispatch
// middleware on every request, independent of registration, so per-identity
// tool projection still works under stateless. See WithStateless's doc
// comment (transports.go) for the full account of this known limitation.
func (s *MCPServer) registerAndSync(ctx context.Context, ss *gosdk.ServerSession, srv *gosdk.Server) {
	// ss.ID()=="" is a stateless temp session: it has no initialize/
	// notifications-initialized handshake to register (go-sdk's
	// serveStateless never calls the InitializedHandler either), and
	// registering it here would mean sessionFor("") — the exact shared-state
	// hazard contextWithSession's doc comment describes. No-op.
	if ss == nil || ss.ID() == "" {
		return
	}
	cs := s.bindSession(ss.ID(), ss)
	cs.owner.Store(s)
	cs.boundServer.Store(srv)
	// Record that this instance saw the client's initialize on ss, so ss's
	// InitializeParams carry capabilities the client actually declared (unlike
	// a rehydrated session's seeded state). See DeclaredClientCapabilities.
	cs.initializedOn.Store(ss)
	// Mark the session local: it was initialized on this instance, so the go-sdk
	// StreamableHTTPHandler owns it and subsequent requests must route there
	// rather than through the cross-replica rehydration path.
	s.localSessions.Store(ss.ID(), struct{}{})
	if !cs.registered.CompareAndSwap(false, true) {
		return
	}
	cs.Initialize()
	if s.hooks != nil {
		s.hooks.registerSession(ctx, cs)
	}
	// The hooks may have installed per-session tools/resources/prompts via
	// SetSessionTools/SetSessionResources/SetSessionPrompts; those calls
	// reconcile onto srv themselves now that boundServer is set. Sync once more
	// here to cover any overlay set before the server was bound.
	s.syncSessionTools(srv, cs)
	s.syncSessionResources(srv, cs)
	s.syncSessionResourceTemplates(srv, cs)
	s.syncSessionPrompts(srv, cs)
}

// syncSessionTools reconciles the session's tool overlay onto its go-sdk server:
// tools present in the overlay are added (overwriting by name) and tools that
// were previously added for this session but are no longer present are removed.
//
// go-sdk's AddTool panics unless the tool's input schema is non-nil with
// top-level type "object". normalizeObjectSchema only normalizes nil/empty
// schemas to {"type":"object"}; non-object schemas ($ref, oneOf, boolean, or an
// object schema with type omitted) pass through verbatim to mirror mcp-go, so
// AddTool can still panic here for a malformed overlay schema. This path runs on
// the live session goroutine (from before-hooks during a request), so an
// unrecovered panic would crash the session/process mid-request. Each tool is
// therefore registered via addSessionTool, which recovers such a panic, logs it,
// and skips the offending tool — one bad overlay schema does not take down the
// session, and the remaining tools in the same overlay still register.
func (s *MCPServer) syncSessionTools(srv *gosdk.Server, cs *clientSession) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	newNames := make(map[string]struct{}, len(cs.tools))
	for name, st := range cs.tools {
		gt, err := toGoSDKTool(st.Tool)
		if err != nil {
			if s.logger != nil {
				s.logger.Warn("skipping per-session tool: conversion failed", "tool", name, "error", err)
			}
			continue
		}
		if !s.addSessionTool(srv, gt, st.Handler) {
			if s.logger != nil {
				s.logger.Warn("skipping per-session tool: AddTool rejected its schema", "tool", name)
			}
			continue
		}
		newNames[name] = struct{}{}
	}
	var removed []string
	for name := range cs.sdkToolNames {
		if _, ok := newNames[name]; !ok {
			removed = append(removed, name)
		}
	}
	if len(removed) > 0 {
		srv.RemoveTools(removed...)
	}
	cs.sdkToolNames = newNames
}

// addSessionTool registers a tool on a per-session go-sdk server, recovering the
// panic go-sdk's AddTool raises when a tool's input schema is non-nil but not
// type:"object" (see normalizeObjectSchema). It returns false (and logs) when the
// tool could not be registered, so the caller skips it rather than crashing the
// session. This mirrors the fault-isolation recover pattern used in
// wrapToolHandler (server.go).
func (s *MCPServer) addSessionTool(srv *gosdk.Server, gt *gosdk.Tool, h ToolHandlerFunc) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if s.logger != nil {
				s.logger.Error("per-session AddTool panicked; skipping tool",
					"tool", gt.Name, "panic", r)
			}
			ok = false
		}
	}()
	srv.AddTool(gt, s.wrapToolHandler(h))
	return true
}

// syncSessionResources reconciles the session's resource overlay onto its
// go-sdk server: resources present in the overlay are added (overwriting by
// URI) and resources that were previously added for this session but are no
// longer present are removed.
//
// go-sdk's AddResource calls url.Parse on the resource URI and PANICS if it
// fails. This path can run on the live session goroutine, so the same check is
// run first and a resource with an unparseable URI is logged and skipped, so one
// bad URI does not take down the session.
func (s *MCPServer) syncSessionResources(srv *gosdk.Server, cs *clientSession) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	newURIs := make(map[string]struct{}, len(cs.resources))
	for uri, sr := range cs.resources {
		gr := &gosdk.Resource{}
		if err := jsonConvert(sr.Resource, gr); err != nil {
			continue
		}
		if _, err := url.Parse(gr.URI); err != nil {
			if s.logger != nil {
				s.logger.Warn("skipping per-session resource: unparseable URI", "uri", uri, "error", err)
			}
			continue
		}
		srv.AddResource(gr, s.wrapServerResource(sr))
		newURIs[gr.URI] = struct{}{}
	}
	var removed []string
	for uri := range cs.sdkResourceURIs {
		if _, ok := newURIs[uri]; !ok {
			removed = append(removed, uri)
		}
	}
	if len(removed) > 0 {
		srv.RemoveResources(removed...)
	}
	cs.sdkResourceURIs = newURIs
}

// syncSessionResourceTemplates reconciles the session's resource-template
// overlay onto its go-sdk server: templates present in the overlay are added
// (overwriting by URI template) and templates that were previously added for
// this session but are no longer present are removed. Like AddResource,
// go-sdk's AddResourceTemplate PANICS on a bad URI (here, an invalid or
// non-absolute URI template); this path can run on the live session goroutine,
// so each template is registered via addSessionResourceTemplate, which recovers
// such a panic, logs it, and skips the offending template so one bad template
// does not take down the session.
func (s *MCPServer) syncSessionResourceTemplates(srv *gosdk.Server, cs *clientSession) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	newURIs := make(map[string]struct{}, len(cs.resourceTemplates))
	for name, srt := range cs.resourceTemplates {
		grt := &gosdk.ResourceTemplate{}
		if err := jsonConvert(srt.Template, grt); err != nil {
			if s.logger != nil {
				s.logger.Warn("skipping per-session resource template: conversion failed",
					"template", name, "error", err)
			}
			continue
		}
		if !s.addSessionResourceTemplate(srv, grt, srt) {
			if s.logger != nil {
				s.logger.Warn("skipping per-session resource template: AddResourceTemplate rejected its URI template",
					"template", name)
			}
			continue
		}
		newURIs[grt.URITemplate] = struct{}{}
	}
	var removed []string
	for uriTemplate := range cs.sdkResourceTemplateURIs {
		if _, ok := newURIs[uriTemplate]; !ok {
			removed = append(removed, uriTemplate)
		}
	}
	if len(removed) > 0 {
		srv.RemoveResourceTemplates(removed...)
	}
	cs.sdkResourceTemplateURIs = newURIs
}

// addSessionResourceTemplate registers a resource template on a per-session
// go-sdk server, recovering the panic go-sdk's AddResourceTemplate raises when
// the URI template is invalid or not absolute. It returns false (and logs) when
// the template could not be registered, so the caller skips it rather than
// crashing the session. Mirrors addSessionTool.
func (s *MCPServer) addSessionResourceTemplate(
	srv *gosdk.Server, grt *gosdk.ResourceTemplate, srt ServerResourceTemplate,
) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if s.logger != nil {
				s.logger.Error("per-session AddResourceTemplate panicked; skipping template",
					"template", grt.Name, "panic", r)
			}
			ok = false
		}
	}()
	srv.AddResourceTemplate(grt, s.wrapServerResourceTemplate(srt))
	return true
}

// syncSessionPrompts reconciles the session's prompt overlay onto its go-sdk
// server: prompts present in the overlay are added (overwriting by name) and
// prompts that were previously added for this session but are no longer present
// are removed. go-sdk serves both prompts/list and prompts/get from a prompt
// registered via AddPrompt, so a per-session prompt injected here is enumerable
// AND gettable without any shim-side dispatch. Unlike AddTool, go-sdk's
// AddPrompt performs no schema/URI validation and cannot panic, so no recover
// wrapper is needed (unlike the tool, resource and resource-template paths).
func (s *MCPServer) syncSessionPrompts(srv *gosdk.Server, cs *clientSession) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	newNames := make(map[string]struct{}, len(cs.prompts))
	for name, sp := range cs.prompts {
		gp := &gosdk.Prompt{}
		if err := jsonConvert(sp.Prompt, gp); err != nil {
			if s.logger != nil {
				s.logger.Warn("skipping per-session prompt: conversion failed", "prompt", name, "error", err)
			}
			continue
		}
		srv.AddPrompt(gp, s.wrapPromptHandler(sp.Handler))
		newNames[gp.Name] = struct{}{}
	}
	var removed []string
	for name := range cs.sdkPromptNames {
		if _, ok := newNames[name]; !ok {
			removed = append(removed, name)
		}
	}
	if len(removed) > 0 {
		srv.RemovePrompts(removed...)
	}
	cs.sdkPromptNames = newNames
}

// isLocalSession reports whether the session ID was initialized on this server
// instance (see MCPServer.localSessions). Stateless requests never reach the
// StreamableHTTPServer code paths that call this (ServeHTTP short-circuits
// stateless serving before any session-ID-keyed lookup), so id=="" is not a
// case this needs to special-case.
func (s *MCPServer) isLocalSession(id string) bool {
	_, ok := s.localSessions.Load(id)
	return ok
}

// forgetSession drops all local bookkeeping for a session ID. It is called on
// DELETE (the go-sdk handler then closes the session) and, through
// terminateSession, when a Validate reports a local session terminated, so a
// later request with the same ID is not mistaken for a live local session.
// Sessions the go-sdk ends on its own are reclaimed by forgetWhenClosed.
func (s *MCPServer) forgetSession(id string) {
	// id=="" would otherwise LoadAndDelete/close the shared entry a stateless
	// contextWithSession call must never create in the first place; guard
	// defensively since forgetSession is reachable from the DELETE path with
	// whatever Mcp-Session-Id header the client sent.
	if id == "" {
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	s.forgetSessionLocked(id)
}

// forgetSessionLocked removes the registry entries for id and closes the
// session's notification channel so the drain goroutine started in
// newClientSession exits. The caller must hold sessionsMu.
func (s *MCPServer) forgetSessionLocked(id string) {
	v, ok := s.sessions.LoadAndDelete(id)
	s.localSessions.Delete(id)
	if ok {
		cs := v.(*clientSession)
		cs.notifClose.Do(func() { close(cs.notifCh) })
	}
}

// terminateSession drops all local bookkeeping for id, as forgetSession does,
// and closes the go-sdk session bound to it, which releases its per-session
// go-sdk server. It is used when a Validate reports a local session
// terminated: that request never reaches the go-sdk handler, so unlike DELETE
// nothing else would close the session. The close runs in the background
// because ServerSession.Close waits for the session's in-flight requests.
func (s *MCPServer) terminateSession(id string) {
	s.sessionsMu.Lock()
	var ss *gosdk.ServerSession
	if v, ok := s.sessions.Load(id); ok {
		ss = v.(*clientSession).goSession.Load()
	}
	s.forgetSessionLocked(id)
	s.sessionsMu.Unlock()
	if ss != nil {
		go func() { _ = ss.Close() }()
	}
}

// bindRehydratedSession binds the clientSession for a session that was created
// on another replica and is being rehydrated here (see StreamableHTTPServer's
// rehydration path). Unlike registerAndSync it does NOT fire OnRegisterSession
// and does NOT mark the session local: a rehydrated session skips the
// initialize handshake (and therefore ToolHive's Generate/CreateSession
// two-phase creation), and cross-replica capability projection is driven by the
// before-list/before-call hooks (ToolHive's lazy per-session tool injection),
// not by OnRegisterSession. Binding owner+boundServer here lets those hooks'
// SetSessionTools/SetSessionResources/SetSessionPrompts reconcile the overlay
// onto srv.
func (s *MCPServer) bindRehydratedSession(id string, ss *gosdk.ServerSession, srv *gosdk.Server) {
	cs := s.bindSession(id, ss)
	cs.owner.Store(s)
	cs.boundServer.Store(srv)
	cs.Initialize()
}

// ClientSessionFromContext returns the ClientSession stored in ctx, or nil.
func ClientSessionFromContext(ctx context.Context) ClientSession {
	if v, ok := ctx.Value(sessionContextKey{}).(ClientSession); ok {
		return v
	}
	return nil
}
