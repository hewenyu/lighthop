//go:build unix

package main

import (
	"os"
	"syscall"
)

func ensurePrivateRuntimeDirMode(dir string) {
	if dir == "" {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.Mode().IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return
	}
	if info.Mode().Perm() != 0o700 {
		_ = os.Chmod(dir, 0o700)
	}
}

func execProcess(argv0 string, argv []string, envv []string) error {
	return syscall.Exec(argv0, argv, envv)
}
