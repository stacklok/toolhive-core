// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const testDomain = "example.org"

func TestValidateTrustDomain(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		td   string
		ok   bool
	}{
		{name: "all allowed classes", td: "example_org-1.test", ok: true},
		{name: "minimum", td: "a", ok: true},
		{name: "maximum", td: strings.Repeat("a", 255), ok: true},
		{name: "not restricted to DNS labels", td: "._-", ok: true},
		{name: "empty input"},
		{name: "too long", td: strings.Repeat("a", 256)},
		{name: "URI", td: idPrefix + testDomain},
		{name: "uppercase", td: "EXAMPLE.org"},
		{name: "port", td: testDomain + ":443"},
		{name: "userinfo", td: "user@" + testDomain},
		{name: "slash", td: testDomain + "/workload"},
		{name: "percent", td: "%65xample.org"},
		{name: "unicode", td: "exámple.org"},
		{name: "space", td: testDomain + " "},
		{name: "control", td: testDomain + "\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateTrustDomain(tt.td)
			if tt.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestParseID(t *testing.T) {
	t.Parallel()

	root := idPrefix + testDomain
	maxPath := "/" + strings.Repeat("a", 2048-len(root)-1)
	longDomain := strings.Repeat("a", 255)
	for _, tt := range []struct {
		name, raw, td, path string
	}{
		{name: "root", raw: root, td: testDomain},
		{name: "maximum domain", raw: idPrefix + longDomain, td: longDomain},
		{name: "workload", raw: "spiffe://example_org/ns/default/sa/web", td: "example_org", path: "/ns/default/sa/web"},
		{name: "agent", raw: "spiffe://agents.example.com/agent/ag_abc123", td: "agents.example.com", path: "/agent/ag_abc123"},
		{name: "case and dots preserved", raw: root + "/Team-A/.hidden/..a/a.", td: testDomain, path: "/Team-A/.hidden/..a/a."},
		{name: "maximum ID", raw: root + maxPath, td: testDomain, path: maxPath},
		{name: "overlong ID", raw: root + maxPath + "a"},
		{name: "overlong domain", raw: idPrefix + longDomain + "a/path"},
		{name: "empty input"},
		{name: "missing scheme", raw: testDomain + "/path"},
		{name: "uppercase scheme", raw: "SPIFFE://" + testDomain + "/path"},
		{name: "uppercase domain", raw: idPrefix + "Example.org/path"},
		{name: "missing domain", raw: idPrefix + "/path"},
		{name: "port", raw: root + ":443/path"},
		{name: "userinfo", raw: idPrefix + "user@" + testDomain + "/path"},
		{name: "query", raw: root + "/path?query"},
		{name: "fragment", raw: root + "/path#fragment"},
		{name: "escaped dot", raw: root + "/%2e"},
		{name: "root slash", raw: root + "/"},
		{name: "empty segment", raw: root + "/one//two"},
		{name: "dot segment", raw: root + "/./path"},
		{name: "dot dot segment", raw: root + "/path/.."},
		{name: "trailing slash", raw: root + "/path/"},
		{name: "unicode path", raw: root + "/café"},
		{name: "invalid UTF-8", raw: root + "/\xff"},
		{name: "control", raw: root + "/path\n"},
		{name: "space", raw: root + "/path "},
		{name: "backslash", raw: root + `/one\two`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			td, path, err := ParseID(tt.raw)
			if tt.td == "" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.td, td)
			require.Equal(t, tt.path, path)

			td, path, err = ParseWorkloadID(tt.raw)
			if tt.path == "" {
				require.Error(t, err)
				require.Empty(t, td)
				require.Empty(t, path)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.td, td)
				require.Equal(t, tt.path, path)
			}
		})
	}
}
