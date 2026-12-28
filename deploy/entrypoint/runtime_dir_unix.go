//go:build unix

package main

import "syscall"

func execProcess(argv0 string, argv []string, envv []string) error {
	return syscall.Exec(argv0, argv, envv)
}
