// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package jose

import "testing"

const typJWT = "JWT"

func TestIsJOSEType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		headerTyp string
		mediaType string
		want      bool
	}{
		{"exact", JWTTypeAccessToken, JWTTypeAccessToken, true},
		{"case-insensitive", "AT+JWT", JWTTypeAccessToken, true},
		{"prefix on header", "application/at+jwt", JWTTypeAccessToken, true},
		{"prefix on media type", JWTTypeAccessToken, "application/at+jwt", true},
		{"different type", typJWT, JWTTypeAccessToken, false},
		{"empty header", "", JWTTypeAccessToken, false},
		{"prefix only", "application/", "application/", false},
		{"whitespace not trimmed", " at+jwt", JWTTypeAccessToken, false},
		{"double prefix", "application/application/at+jwt", JWTTypeAccessToken, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsJOSEType(tt.headerTyp, tt.mediaType); got != tt.want {
				t.Errorf("IsJOSEType(%q, %q) = %v, want %v", tt.headerTyp, tt.mediaType, got, tt.want)
			}
		})
	}
}

func TestIsIDJAG(t *testing.T) {
	t.Parallel()

	if !IsIDJAG("application/OAUTH-ID-JAG+JWT") || IsIDJAG(JWTTypeAccessToken) {
		t.Error("IsIDJAG must match only the ID-JAG type")
	}
}

func TestIsWAG(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		headerTyp string
		want      bool
	}{
		{"exact", JWTTypeWAG, true},
		{"case-insensitive", "OAUTH-WAG+JWT", true},
		{"prefix", "application/oauth-wag+jwt", true},
		{"prefix and case", "Application/OAuth-WAG+JWT", true},
		{"empty", "", false},
		{"different subtype", "oauth-wag+json", false},
		{"missing oauth prefix", "wag+jwt", false},
		{"ID-JAG", JWTTypeIDJAG, false},
		{"access token", JWTTypeAccessToken, false},
		{"plain JWT", typJWT, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsWAG(tt.headerTyp); got != tt.want {
				t.Errorf("IsWAG(%q) = %v, want %v", tt.headerTyp, got, tt.want)
			}
		})
	}
}

func TestIsAuthorizationGrant(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		headerTyp string
		want      bool
	}{
		{"WAG exact", JWTTypeWAG, true},
		{"WAG prefix and case", "Application/OAuth-WAG+JWT", true},
		{"ID-JAG exact", JWTTypeIDJAG, true},
		{"ID-JAG prefix and case", "APPLICATION/OAUTH-ID-JAG+JWT", true},
		{"empty", "", false},
		{"different subtype", "oauth-wag+json", false},
		{"missing oauth prefix", "wag+jwt", false},
		{"access token", JWTTypeAccessToken, false},
		{"plain JWT", typJWT, false},
		{"logout token", JWTTypeLogout, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsAuthorizationGrant(tt.headerTyp); got != tt.want {
				t.Errorf("IsAuthorizationGrant(%q) = %v, want %v", tt.headerTyp, got, tt.want)
			}
		})
	}
}
