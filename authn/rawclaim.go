// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
)

// RawClaim returns the JSON value of the top-level claim named name. It matches
// the member name after unescaping, with case-sensitive comparison. The returned
// bytes are exactly the value text in the base64url-decoded payload segment,
// not a re-encoding: string escapes and whitespace inside the value are
// preserved. For example, `"\u00e9"` remains `"\u00e9"`, while a literal `é`
// remains literal. Leading and trailing whitespace around the value is not
// included. The bytes are suitable for hashing and byte comparison.
//
// Each call returns a new copy that the caller may change. A claim with the
// JSON value `null` returns the four bytes `null` and true. RawClaim returns
// false for an absent claim and for a Principal that no verifier in this module
// returned (Validator.Validate, TrustSet.Verify, or a SPIFFE verifier), such
// as a zero value, a struct literal, or a Principal rebuilt from JSON. The payload is unexported and is
// not marshaled. Decoding JSON into a reused Principal does not clear the
// retained payload; decode into a fresh Principal or reset it to Principal{}
// first to avoid stale provenance.
//
// To preserve number precision when decoding nested values, use
// [json.Decoder.UseNumber] or [encoding/json/jsontext]. The retained payload
// excludes the JOSE header and signature and is not a usable credential.
func (p Principal) RawClaim(name string) (json.RawMessage, bool) {
	if p.payload == nil {
		return nil, false
	}

	dec := jsontext.NewDecoder(bytes.NewReader(*p.payload.data))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return nil, false
	}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		if tok.String() == name {
			v, err := dec.ReadValue()
			if err != nil {
				return nil, false
			}
			return json.RawMessage(bytes.Clone(v)), true
		}
		if err := dec.SkipValue(); err != nil {
			return nil, false
		}
	}
	return nil, false
}
