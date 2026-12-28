//go:build windows

package main

import "errors"

func execProcess(string, []string, []string) error {
	return errors.New("container entrypoint exec requires unix")
}
