//go:build !windows

package store

import (
	"fmt"
	"os"
)

func ensureSQLiteFileMode(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open sqlite file %s: %w", path, err)
	}
	chmodErr := f.Chmod(0o600)
	closeErr := f.Close()
	if chmodErr != nil {
		return fmt.Errorf("chmod sqlite file %s: %w", path, chmodErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close sqlite file %s: %w", path, closeErr)
	}
	return nil
}
