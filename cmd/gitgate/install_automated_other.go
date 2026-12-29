//go:build !windows

package main

import "errors"

func runWindowsAutomatedInstall(windowsAutomatedInstallOptions) error {
	return errors.New("Windows automated installation is not available on this operating system")
}
