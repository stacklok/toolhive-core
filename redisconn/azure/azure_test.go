// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

type fakeCredential struct {
	token  string
	err    error
	scopes []string
}

func (f *fakeCredential) GetToken(_ context.Context, options policy.TokenRequestOptions) (azcore.AccessToken, error) {
	f.scopes = options.Scopes
	return azcore.AccessToken{Token: f.token}, f.err
}

const (
	testPrincipalID = "principal-id"
	errUsername     = "username"
)

func TestConfigValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"empty is valid", Config{}, ""},
		{"explicit username", Config{Username: testPrincipalID}, ""},
		{"custom scope", Config{Scope: ManagedRedisScope}, ""},
		{"cache scope", Config{Scope: Scope}, ""},
		{"scope with CRLF", Config{Scope: "a\r\nb"}, "scope"},
		{"well-formed non-Redis scope", Config{Scope: "https://graph.microsoft.com/.default"}, "scope"},
		{"username with control char", Config{Username: "a\x00b"}, errUsername},
		{"username with CR", Config{Username: "a\rb"}, errUsername},
		{"username with C1 control", Config{Username: "a\u0085b"}, errUsername},
		{"username at limit", Config{Username: strings.Repeat("a", maxFieldLen)}, ""},
		{"username too long", Config{Username: strings.Repeat("a", maxFieldLen+1)}, errUsername},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewDynamicAuthIsLazy(t *testing.T) {
	t.Parallel()
	auth, err := NewDynamicAuth(Config{Username: testPrincipalID})
	if err != nil {
		t.Fatal(err)
	}
	if auth == nil || auth.CredentialsProviderContext == nil || auth.ConnMaxLifetime != DefaultConnMaxLifetime {
		t.Fatalf("auth = %#v", auth)
	}
}

func TestDynamicAuthCredentials(t *testing.T) {
	t.Parallel()
	credential := &fakeCredential{token: "access-token"}
	auth := dynamicAuth(Config{Username: testPrincipalID}, credential)
	username, password, err := auth.CredentialsProviderContext(t.Context())
	if err != nil || username != testPrincipalID || password != "access-token" {
		t.Fatalf("credentials = %q, %q, %v", username, password, err)
	}
	if len(credential.scopes) != 1 || credential.scopes[0] != Scope {
		t.Fatalf("scopes = %v", credential.scopes)
	}
}

func TestDynamicAuthErrorIsRedacted(t *testing.T) {
	t.Parallel()
	credential := &fakeCredential{err: errors.New("token acquisition failed")}
	auth := dynamicAuth(Config{Username: testPrincipalID}, credential)
	username, password, err := auth.CredentialsProviderContext(t.Context())
	if err == nil || username != "" || password != "" || !strings.Contains(err.Error(), "dynamic auth (azureAd)") {
		t.Fatalf("credentials = %q, %q, %v", username, password, err)
	}
}

func testJWT(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func TestDynamicAuthScope(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, scope, want string }{
		{"default is Cache for Redis", "", Scope},
		{"Managed Redis", ManagedRedisScope, "https://redis.azure.com/.default"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			credential := &fakeCredential{token: "t"}
			auth := dynamicAuth(Config{Username: testPrincipalID, Scope: tt.scope}, credential)
			if _, _, err := auth.CredentialsProviderContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(credential.scopes) != 1 || credential.scopes[0] != tt.want {
				t.Fatalf("scopes = %v, want %q", credential.scopes, tt.want)
			}
		})
	}
}

func TestDynamicAuthDerivesUsernameFromOID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, token, wantUser string
		wantErr               bool
	}{
		{"oid claim", testJWT(`{"oid":"object-id"}`), "object-id", false},
		{"no oid", testJWT(`{"sub":"x"}`), "", true},
		{"not a jwt", "opaque", "", true},
		{"bad base64", "a.!!!.c", "", true},
		{"bad json", testJWT(`{`), "", true},
		{"two segments", "a.b", "", true},
		{"four segments", testJWT(`{"oid":"x"}`) + ".extra", "", true},
		{"numeric oid", testJWT(`{"oid":123}`), "", true},
		{"empty oid", testJWT(`{"oid":""}`), "", true},
		{"oid with CRLF", testJWT(`{"oid":"a\r\nb"}`), "", true},
		{"oid too long", testJWT(`{"oid":"` + strings.Repeat("a", maxFieldLen+1) + `"}`), "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auth := dynamicAuth(Config{}, &fakeCredential{token: tt.token})
			user, pass, err := auth.CredentialsProviderContext(t.Context())
			if tt.wantErr {
				if err == nil || user != "" || pass != "" || strings.Contains(err.Error(), tt.token) {
					t.Fatalf("got %q, %q, %v", user, pass, err)
				}
				return
			}
			if err != nil || user != tt.wantUser || pass != tt.token {
				t.Fatalf("got %q, %q, %v", user, pass, err)
			}
		})
	}
}

func TestExplicitUsernameOverridesOID(t *testing.T) {
	t.Parallel()
	auth := dynamicAuth(Config{Username: "explicit"}, &fakeCredential{token: testJWT(`{"oid":"other"}`)})
	user, _, err := auth.CredentialsProviderContext(t.Context())
	if err != nil || user != "explicit" {
		t.Fatalf("user = %q, err = %v", user, err)
	}
}
