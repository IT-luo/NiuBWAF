//go:build !windows

package main

import "errors"

func handleServiceCommand([]string) bool { return false }

func startWindowsServiceUpdate(_, _, _, _ string) error {
	return errors.New("Windows service update is unavailable on this platform")
}
