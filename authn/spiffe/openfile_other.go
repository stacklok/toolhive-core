// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package spiffe

import "os"

// Non-Unix platforms lack a portable nonblocking open flag. Open the
// configured path as-is; the caller checks the descriptor before reading.
func openRegularNonBlock(path string) (*os.File, error) {
	//nolint:gosec // G304: the caller configures this path; the open descriptor is checked before reading.
	return os.Open(path)
}
