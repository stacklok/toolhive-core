// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	metadataTestIssuer   = "https://auth.example.com/realms/mcp"
	metadataTestResource = "https://mcp.example.com/mcp"
	metadataTestPath     = "/.well-known/oauth-protected-resource/mcp"
	metadataTestOrigin   = "https://app.example.com"

	metadataTestScopeFilesRead = "files:read"
	jsonKeyResource            = "resource"
	jsonKeyAuthzServers        = "authorization_servers"
	jsonKeyBearerMethods       = "bearer_methods_supported"
	jsonKeyScopesSupported     = "scopes_supported"
	metadataTestBearerMethod   = "header"
)

// serveMetadata sends one request with the given method and optional Origin
// header to handler and returns the recorded response.
func serveMetadata(t *testing.T, handler http.Handler, method, origin string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(context.Background(), method, metadataTestPath, nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestResourceMetadataHandlerResponses(t *testing.T) {
	t.Parallel()

	const (
		corsMethods = "GET, OPTIONS"
		corsHeaders = "mcp-protocol-version, Content-Type, Authorization"
		corsMaxAge  = "86400"
	)

	tests := []struct {
		name       string
		method     string
		origin     string
		wantStatus int
		wantOrigin string
		skipBody   bool // httptest.NewRecorder keeps the body of a HEAD response
		wantJSON   bool
		wantBody   bool
	}{
		{
			name:       "GET with Origin echoes the origin",
			method:     http.MethodGet,
			origin:     metadataTestOrigin,
			wantStatus: http.StatusOK,
			wantOrigin: metadataTestOrigin,
			wantJSON:   true,
			wantBody:   true,
		},
		{
			name:       "GET without Origin allows any origin",
			method:     http.MethodGet,
			wantStatus: http.StatusOK,
			wantOrigin: "*",
			wantJSON:   true,
			wantBody:   true,
		},
		{
			name:       "OPTIONS with Origin is a 204 preflight",
			method:     http.MethodOptions,
			origin:     metadataTestOrigin,
			wantStatus: http.StatusNoContent,
			wantOrigin: metadataTestOrigin,
		},
		{
			name:       "OPTIONS without Origin is a 204 preflight",
			method:     http.MethodOptions,
			wantStatus: http.StatusNoContent,
			wantOrigin: "*",
		},
		{
			name:       "HEAD with Origin has status and headers",
			method:     http.MethodHead,
			origin:     metadataTestOrigin,
			wantStatus: http.StatusOK,
			wantOrigin: metadataTestOrigin,
			wantJSON:   true,
			skipBody:   true,
		},
		{
			name:       "HEAD without Origin has status and headers",
			method:     http.MethodHead,
			wantStatus: http.StatusOK,
			wantOrigin: "*",
			wantJSON:   true,
			skipBody:   true,
		},
		{
			name:       "POST serves the JSON",
			method:     http.MethodPost,
			origin:     metadataTestOrigin,
			wantStatus: http.StatusOK,
			wantOrigin: metadataTestOrigin,
			wantJSON:   true,
			wantBody:   true,
		},
		{
			name:       "DELETE serves the JSON",
			method:     http.MethodDelete,
			wantStatus: http.StatusOK,
			wantOrigin: "*",
			wantJSON:   true,
			wantBody:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			handler := NewResourceMetadataHandler(metadataTestIssuer, metadataTestResource, []string{testScopeOpenID, testScopeProfile})
			rec := serveMetadata(t, handler, tt.method, tt.origin)

			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.Equal(t, tt.wantOrigin, rec.Header().Get("Access-Control-Allow-Origin"))
			assert.Contains(t, rec.Header().Values("Vary"), "Origin")
			assert.Equal(t, corsMethods, rec.Header().Get("Access-Control-Allow-Methods"))
			assert.Equal(t, corsHeaders, rec.Header().Get("Access-Control-Allow-Headers"))
			assert.Equal(t, corsMaxAge, rec.Header().Get("Access-Control-Max-Age"))
			assert.Empty(t, rec.Header().Get("Allow"))

			if tt.wantJSON {
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			}
			if tt.skipBody {
				return
			}
			if tt.wantBody {
				assert.NotEmpty(t, rec.Body.Bytes())
			} else {
				assert.Empty(t, rec.Body.Bytes())
			}
		})
	}
}

func TestResourceMetadataHandlerBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		issuer      string
		resourceURL string
		scopes      []string
		want        map[string]any
	}{
		{
			name:        "issuer and scopes are served",
			issuer:      metadataTestIssuer,
			resourceURL: metadataTestResource,
			scopes:      []string{testScopeToolsCall, metadataTestScopeFilesRead},
			want: map[string]any{
				jsonKeyResource:        metadataTestResource,
				jsonKeyAuthzServers:    []any{metadataTestIssuer},
				jsonKeyBearerMethods:   []any{metadataTestBearerMethod},
				jsonKeyScopesSupported: []any{testScopeToolsCall, metadataTestScopeFilesRead},
			},
		},
		{
			name:        "empty issuer omits authorization_servers",
			issuer:      "",
			resourceURL: metadataTestResource,
			scopes:      []string{testScopeOpenID},
			want: map[string]any{
				jsonKeyResource:        metadataTestResource,
				jsonKeyBearerMethods:   []any{metadataTestBearerMethod},
				jsonKeyScopesSupported: []any{testScopeOpenID},
			},
		},
		{
			name:        "nil scopes default to openid",
			issuer:      metadataTestIssuer,
			resourceURL: metadataTestResource,
			scopes:      nil,
			want: map[string]any{
				jsonKeyResource:        metadataTestResource,
				jsonKeyAuthzServers:    []any{metadataTestIssuer},
				jsonKeyBearerMethods:   []any{metadataTestBearerMethod},
				jsonKeyScopesSupported: []any{testScopeOpenID},
			},
		},
		{
			name:        "empty scopes default to openid",
			issuer:      metadataTestIssuer,
			resourceURL: metadataTestResource,
			scopes:      []string{},
			want: map[string]any{
				jsonKeyResource:        metadataTestResource,
				jsonKeyAuthzServers:    []any{metadataTestIssuer},
				jsonKeyBearerMethods:   []any{metadataTestBearerMethod},
				jsonKeyScopesSupported: []any{testScopeOpenID},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			handler := NewResourceMetadataHandler(tt.issuer, tt.resourceURL, tt.scopes)
			rec := serveMetadata(t, handler, http.MethodGet, "")
			require.Equal(t, http.StatusOK, rec.Code)

			var got map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResourceMetadataHandlerEmptyResourceURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
	}{
		{name: "GET is not found", method: http.MethodGet},
		{name: "HEAD is not found", method: http.MethodHead},
		{name: "POST is not found", method: http.MethodPost},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			handler := NewResourceMetadataHandler(metadataTestIssuer, "", []string{testScopeOpenID})
			rec := serveMetadata(t, handler, tt.method, metadataTestOrigin)

			assert.Equal(t, http.StatusNotFound, rec.Code)
			assert.Empty(t, rec.Body.Bytes())
		})
	}
}

func TestResourceMetadataHandlerScopesCopied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(scopes []string) []string
	}{
		{
			name: "overwriting an element does not change the served scopes",
			mutate: func(scopes []string) []string {
				scopes[0] = "changed"
				return scopes
			},
		},
		{
			name: "reslicing to a shorter view does not change the served scopes",
			mutate: func(scopes []string) []string {
				return scopes[:1]
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scopes := []string{testScopeToolsCall, metadataTestScopeFilesRead}
			handler := NewResourceMetadataHandler(metadataTestIssuer, metadataTestResource, scopes)
			tt.mutate(scopes)

			rec := serveMetadata(t, handler, http.MethodGet, "")
			require.Equal(t, http.StatusOK, rec.Code)

			var got struct {
				ScopesSupported []string `json:"scopes_supported"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			assert.Equal(t, []string{testScopeToolsCall, metadataTestScopeFilesRead}, got.ScopesSupported)
		})
	}
}
