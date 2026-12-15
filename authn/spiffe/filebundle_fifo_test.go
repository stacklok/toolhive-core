// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package spiffe

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFileBundleRejectsFIFOWithoutWriter(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bundle.fifo")
	require.NoError(t, syscall.Mkfifo(path, 0o600))

	// A blocking open would wait for a writer indefinitely. Don't open one:
	// the constructor must reject the FIFO based on its file type alone.
	type result struct {
		bundle *FileBundle
		err    error
	}
	done := make(chan result, 1)
	go func() {
		f, err := NewFileBundle(path, WithNoPolling())
		done <- result{bundle: f, err: err}
	}()
	got := awaitFileBundleResult(t, done)
	if got.bundle != nil {
		require.NoError(t, got.bundle.Close())
	}
	require.ErrorContains(t, got.err, "not regular")
	require.Nil(t, got.bundle)
}
