//go:build !windows

package firewall

import (
	"context"
	"errors"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// WindowsPermanentAllowedPort describes a permanent Windows Firewall port.
type WindowsPermanentAllowedPort struct {
	Protocol domain.Protocol
	Port     uint16
}

// ApplyWindowsSecureFirewall is available only on Windows.
func ApplyWindowsSecureFirewall(
	_ context.Context,
	_ []WindowsPermanentAllowedPort,
) error {
	return errors.New("Windows Secure Mode is supported only on Windows")
}
