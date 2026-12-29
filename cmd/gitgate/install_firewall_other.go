//go:build !windows

package main

import (
	"context"
	"errors"

	"github.com/anderssupertec/GitGate/internal/config"
)

func prepareWindowsFirewallForResume(
	_ context.Context,
	_ config.Config,
	_ bool,
) error {
	return errors.New("Windows Firewall installation is supported only on Windows")
}
