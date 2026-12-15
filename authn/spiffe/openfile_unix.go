// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package spiffe

import (
	"os"
	"syscall"
)

// Leave path resolution to the OS: cleaning can change the meaning of a
// symlink followed by '..'. Use nonblocking open so a FIFO cannot stall Stat.
func openRegularNonBlock(path string) (*os.File, error) {
	//nolint:gosec // G304: the caller configures this path; the open descriptor is checked before reading.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
