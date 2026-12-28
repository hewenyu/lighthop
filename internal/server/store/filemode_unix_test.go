//go:build !windows

package store_test

import (
	"os"
	"testing"
)

func assertSQLiteOwnerOnlyFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s permissions = %04o, want 0600", path, perm)
	}
}
