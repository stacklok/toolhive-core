// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testJSONNull = "null"

func newRawClaimValidator(t *testing.T) (rsaPair, *jwksServer, *Validator) {
	t.Helper()
	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)
	v, err := NewValidator(context.Background(), js.configFor())
	require.NoError(t, err)
	t.Cleanup(v.Close)
	return key, js, v
}

func rawClaimToken(t *testing.T, key rsaPair, issuer, extra string) string {
	t.Helper()
	payload, err := json.Marshal(defaultClaims(issuer))
	require.NoError(t, err)
	if extra != "" {
		payload = append(payload[:len(payload)-1], ',')
		payload = append(payload, extra...)
		payload = append(payload, '}')
	}
	return signRaw(t, jwt.SigningMethodRS256, key.priv, []byte(`{"alg":"RS256","kid":"k1"}`), payload)
}

func TestRawClaim(t *testing.T) {
	t.Parallel()

	key, js, v := newRawClaimValidator(t)
	tests := []struct {
		name  string
		extra string
		claim string
		want  string
		found bool
	}{
		{"large nested integer", `"authorization_details":[{"type":"payment","amount":9007199254740993}]`, "authorization_details", `[{"type":"payment","amount":9007199254740993}]`, true},
		{"escaped name", `"authorization_\u0064etails":[1]`, "authorization_details", `[1]`, true},
		{"escapes kept", `"note":"caf\u00e9"`, "note", `"caf\u00e9"`, true},
		{"inner whitespace", `"obj": { "a" : 1 } `, "obj", `{ "a" : 1 }`, true},
		{"null claim", `"x":null`, "x", testJSONNull, true},
		{"missing claim", "", "absent", "", false},
		{"nested name is not top-level", `"outer":{"inner":1}`, "inner", "", false},
		{"top-level after nested same name", `"a":{"x":1},"x":2`, "x", `2`, true},
		{"case-sensitive", `"note":"a"`, "Note", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			token := rawClaimToken(t, key, js.srv.URL, tt.extra)
			p, err := v.Validate(context.Background(), token)
			require.NoError(t, err)

			raw, found := p.RawClaim(tt.claim)
			require.Equal(t, tt.found, found)
			if !tt.found {
				assert.Nil(t, raw)
				return
			}
			assert.Equal(t, tt.want, string(raw))
		})
	}
}

func TestRawClaimPreservesLargeInteger(t *testing.T) {
	t.Parallel()

	key, js, v := newRawClaimValidator(t)
	token := rawClaimToken(t, key, js.srv.URL, `"authorization_details":[{"type":"payment","amount":9007199254740993}]`)
	p, err := v.Validate(context.Background(), token)
	require.NoError(t, err)

	raw, found := p.RawClaim("authorization_details")
	require.True(t, found)
	var details []map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&details))
	require.Len(t, details, 1)
	assert.Equal(t, json.Number("9007199254740993"), details[0]["amount"])

	// Claims decodes the same number as float64 and loses the last digit.
	decoded, ok := p.Claims["authorization_details"].([]any)
	require.True(t, ok)
	require.Len(t, decoded, 1)
	item, ok := decoded[0].(map[string]any)
	require.True(t, ok)
	amount, ok := item["amount"].(float64)
	require.True(t, ok)
	assert.NotEqual(t, "9007199254740993", strconv.FormatFloat(amount, 'f', -1, 64))
}

func TestRawClaimTrustSet(t *testing.T) {
	t.Parallel()

	issuer := newTSIssuer(t)
	const trustID = "raw-claim"
	s := newSet(t, []Trust{issuer.trust(trustID)})

	payload, err := json.Marshal(defaultClaims(issuer.url()))
	require.NoError(t, err)
	payload = append(payload[:len(payload)-1], `,"authorization_details":[{"type":"payment","amount":9007199254740993}]}`...)
	token := signRaw(t, jwt.SigningMethodRS256, issuer.key.priv,
		[]byte(`{"alg":"RS256","kid":"k1"}`), payload)

	p, err := s.Verify(context.Background(), token)
	require.NoError(t, err)
	claim, found := p.RawClaim("authorization_details")
	require.True(t, found)
	assert.Equal(t, `[{"type":"payment","amount":9007199254740993}]`, string(claim))
	assert.Equal(t, trustID, p.Trust.ID)
}

func TestRawClaimCopy(t *testing.T) {
	t.Parallel()

	key, js, v := newRawClaimValidator(t)
	token := rawClaimToken(t, key, js.srv.URL, `"obj": { "a" : 1 }`)
	p, err := v.Validate(context.Background(), token)
	require.NoError(t, err)

	first, found := p.RawClaim("obj")
	require.True(t, found)
	require.Equal(t, `{ "a" : 1 }`, string(first))
	first[0] = '['
	second, found := p.RawClaim("obj")
	require.True(t, found)
	assert.Equal(t, `{ "a" : 1 }`, string(second))
}

func TestRawClaimFormattingDoesNotExposePayload(t *testing.T) {
	t.Parallel()

	key, js, v := newRawClaimValidator(t)
	const marker = `\u0053\u0059\u004e\u0054\u0048`
	p, err := v.Validate(context.Background(), rawClaimToken(t, key, js.srv.URL, `"synthetic":"`+marker+`"`))
	require.NoError(t, err)
	raw, ok := p.RawClaim("synthetic")
	require.True(t, ok)
	require.Contains(t, string(raw), marker)
	decimal := strings.Trim(fmt.Sprintf("%v", []byte(marker)), "[]")

	check := func(t *testing.T, output string) {
		t.Helper()
		assert.NotContains(t, output, marker)
		assert.NotContains(t, output, decimal)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			check(t, fmt.Sprintf(format, p))
			check(t, fmt.Sprintf(format, &p))
		})
	}
	var output bytes.Buffer
	slog.New(slog.NewTextHandler(&output, nil)).Info("principal", "value", p, "pointer", &p)
	check(t, output.String())
}

func TestRawClaimAfterJSONDecode(t *testing.T) {
	t.Parallel()

	key, js, v := newRawClaimValidator(t)
	verified, err := v.Validate(context.Background(), rawClaimToken(t, key, js.srv.URL, ""))
	require.NoError(t, err)
	raw, found := verified.RawClaim("sub")
	require.True(t, found)
	require.Equal(t, `"alice"`, string(raw))

	data, err := json.Marshal(verified)
	require.NoError(t, err)
	require.NotContains(t, string(data), "payload")

	decoders := []struct {
		name   string
		decode func([]byte, any) error
	}{
		{"v1", json.Unmarshal},
		{"v2", func(b []byte, out any) error { return jsonv2.Unmarshal(b, out) }},
	}
	for _, d := range decoders {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()

			// Decoding into a reused Principal keeps the old verified payload,
			// as the RawClaim doc warns.
			reused := verified
			require.NoError(t, d.decode([]byte(`{"Subject":"mallory"}`), &reused))
			assert.Equal(t, "mallory", reused.Subject)
			raw, found := reused.RawClaim("sub")
			assert.True(t, found)
			assert.Equal(t, `"alice"`, string(raw))

			// A fresh Principal rebuilt from JSON has no payload.
			var rebuilt Principal
			require.NoError(t, d.decode(data, &rebuilt))
			assert.Equal(t, testSubject, rebuilt.Claims["sub"])
			raw, found = rebuilt.RawClaim("sub")
			assert.False(t, found)
			assert.Nil(t, raw)
		})
	}

	t.Run("zero value", func(t *testing.T) {
		t.Parallel()
		raw, found := Principal{}.RawClaim("sub")
		assert.False(t, found)
		assert.Nil(t, raw)
	})
}

func TestRawClaimRejectedToken(t *testing.T) {
	t.Parallel()

	key, js, v := newRawClaimValidator(t)
	valid := rawClaimToken(t, key, js.srv.URL, "")
	p, err := v.Validate(context.Background(), valid)
	require.NoError(t, err)
	raw, found := p.RawClaim("sub")
	require.True(t, found)
	require.Equal(t, `"alice"`, string(raw))

	wrongKey := mintRSA(t, "k1")
	invalid := rawClaimToken(t, wrongKey, js.srv.URL, "")
	p, err = v.Validate(context.Background(), invalid)
	requireAuthnError(t, err, CodeInvalidToken, ReasonSignature)
	raw, found = p.RawClaim("sub")
	assert.False(t, found)
	assert.Nil(t, raw)

	policyRejected := rawClaimToken(t, key, js.srv.URL, `"cnf":{"jkt":"synthetic"}`)
	cfg := js.configFor()
	cfg.AllowCNF = true
	permissive, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(permissive.Close)
	_, err = permissive.Validate(context.Background(), policyRejected)
	require.NoError(t, err)
	p, err = v.Validate(context.Background(), policyRejected)
	requireAuthnError(t, err, CodeInvalidToken, ReasonTokenKind)
	raw, found = p.RawClaim("sub")
	assert.False(t, found)
	assert.Nil(t, raw)
}
