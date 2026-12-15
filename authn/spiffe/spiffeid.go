// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"errors"
	"fmt"
	"strings"
)

const (
	idPrefix             = "spiffe://"
	maxTrustDomainLength = 255
	maxIDLength          = 2048
)

// ValidateTrustDomain checks a bare SPIFFE trust domain, not a SPIFFE ID.
// A trust domain is 1 to 255 bytes from [a-z0-9._-].
func ValidateTrustDomain(td string) error {
	if len(td) == 0 || len(td) > maxTrustDomainLength {
		return fmt.Errorf("spiffe: trust domain must be 1 to %d bytes", maxTrustDomainLength)
	}
	for i := range len(td) {
		if !isDomainByte(td[i]) {
			return errors.New("spiffe: invalid trust domain character")
		}
	}
	return nil
}

func isDomainByte(b byte) bool {
	return 'a' <= b && b <= 'z' || '0' <= b && b <= '9' || b == '.' || b == '_' || b == '-'
}

// ParseID checks a SPIFFE ID without URL normalization or decoding. It
// returns the bare trust domain and the path (including its leading slash),
// or an empty path for a trust-domain-only ID.
func ParseID(raw string) (trustDomain, path string, err error) {
	if len(raw) > maxIDLength {
		return "", "", fmt.Errorf("spiffe: ID exceeds %d bytes", maxIDLength)
	}
	body, ok := strings.CutPrefix(raw, idPrefix)
	if !ok {
		return "", "", errors.New("spiffe: ID must start with spiffe://")
	}
	if strings.ContainsAny(body, "?#%") {
		return "", "", errors.New("spiffe: ID must not contain a query, fragment, or percent encoding")
	}
	td, rest, hasSlash := strings.Cut(body, "/")
	if err := ValidateTrustDomain(td); err != nil {
		return "", "", err
	}
	if !hasSlash {
		return td, "", nil
	}
	for segment := range strings.SplitSeq(rest, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", "", errors.New("spiffe: ID path contains an empty or dot segment")
		}
		for i := range len(segment) {
			b := segment[i]
			if !isDomainByte(b) && (b < 'A' || b > 'Z') {
				return "", "", errors.New("spiffe: invalid ID path character")
			}
		}
	}
	return td, body[len(td):], nil
}

// ParseWorkloadID is like ParseID but requires a non-empty workload path.
func ParseWorkloadID(raw string) (trustDomain, path string, err error) {
	td, path, err := ParseID(raw)
	if err != nil {
		return "", "", err
	}
	if path == "" {
		return "", "", errors.New("spiffe: workload ID requires a path")
	}
	return td, path, nil
}
