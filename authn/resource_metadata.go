// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"encoding/json"
	"net/http"
	"slices"
)

// resourceMetadata is the RFC 9728 protected-resource metadata document.
type resourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported"`
}

// NewResourceMetadataHandler returns a handler that serves the RFC 9728
// protected-resource metadata document for a resource server.
//
// Mount the handler at the path of the resource_metadata URL that Challenge.Header
// puts on challenges. For example, if the resource URL is
// https://mcp.example.com/mcp, the resource_metadata URL is
// https://mcp.example.com/.well-known/oauth-protected-resource/mcp, so mount the
// handler at /.well-known/oauth-protected-resource/mcp.
//
// resourceURL must be exactly the Challenge.ResourceURL used for challenges.
// RFC 9728 §3.3 clients reject metadata whose resource differs from the
// identifier the well-known URL was built from.
//
// The document has resource set to resourceURL, authorization_servers set to
// [issuer] (omitted when issuer is empty), bearer_methods_supported set to
// ["header"], and scopes_supported set to a copy of scopes, or ["openid"] when
// scopes is empty. The JSON is built once, when the handler is created, so
// later changes to the caller's scopes slice do not affect the response.
//
// Every response carries Access-Control-Allow-Origin, set to the request's Origin
// header or "*" when there is none, and Vary: Origin. Preflight Access-Control
// headers allow the GET and OPTIONS methods, the mcp-protocol-version,
// Content-Type and Authorization request headers, and a max age of 86400 seconds.
//
// OPTIONS returns 204 No Content with no body. Every other method (GET, HEAD,
// POST and so on) returns 200 with the JSON body and Content-Type
// application/json, or 404 when resourceURL is empty. net/http omits the body
// of a HEAD response.
func NewResourceMetadataHandler(issuer, resourceURL string, scopes []string) http.Handler {
	scopesSupported := slices.Clone(scopes)
	if len(scopesSupported) == 0 {
		scopesSupported = []string{"openid"}
	}

	doc := resourceMetadata{
		Resource:               resourceURL,
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        scopesSupported,
	}
	if issuer != "" {
		doc.AuthorizationServers = []string{issuer}
	}

	// Marshalling a struct of plain strings and string slices cannot fail.
	body, _ := json.Marshal(doc)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()

		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = "*"
		}
		h.Set("Access-Control-Allow-Origin", origin)
		h.Add("Vary", "Origin")
		h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "mcp-protocol-version, Content-Type, Authorization")
		h.Set("Access-Control-Max-Age", "86400")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if resourceURL == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}
