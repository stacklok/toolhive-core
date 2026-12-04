// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
)

// checkStrictJSON reports whether seg is exactly one JSON value under the
// strict decoder in encoding/json/jsontext, with its default options. The
// decoder refuses a repeated object member name at any depth, invalid UTF-8
// and invalid surrogate escapes, such as a lone \ud800. Bytes after the value
// are refused, apart from whitespace. The input is not otherwise changed.
//
// encoding/json keeps the last of a repeated name and replaces invalid UTF-8
// with U+FFFD. RFC 7515 Section 4 lets a JWS parser either reject repeated
// header names or keep the last one. This package rejects them, as I-JSON
// (RFC 7493) does, and applies the same rule to the payload, so that every
// parser that reads a signed token sees the same value.
//
// On success it returns (false, nil). On failure, jwtShaped reports whether
// encoding/json accepts seg while the strict decoder refuses it. That is the
// case for the repeated-name, invalid-UTF-8 and lone-surrogate failures above.
// It is false for trailing data and for bytes that are not JSON.
//
// The error text is log-safe. The decoder's own message can carry member names
// and JSON pointers taken from the input, so it is rendered through
// quoteUntrusted and never wrapped.
func checkStrictJSON(seg []byte) (jwtShaped bool, err error) {
	dec := jsontext.NewDecoder(bytes.NewReader(seg))
	if _, err := dec.ReadValue(); err != nil {
		return json.Valid(seg), fmt.Errorf("invalid JSON: %s", quoteUntrusted(err.Error()))
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return json.Valid(seg), errors.New("trailing data after JSON value")
	}
	return false, nil
}
