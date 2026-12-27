//go:build windows

package main

import "errors"

func ensurePrivateRuntimeDirMode(string) {}

func execProcess(string, []string, []string) error {
	return errors.New("container entrypoint exec requires unix")
}
