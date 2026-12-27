package firewall

import "fmt"

// ValidateLinuxUFWBackend verifies that UFW is the only active
// firewall manager supported by the current Linux backend.
func ValidateLinuxUFWBackend(
	detection LinuxFirewallDetection,
) error {
	if err := detection.Validate(); err != nil {
		return err
	}

	if !containsManager(detection.Active, LinuxFirewallUFW) {
		return fmt.Errorf(
			"unsupported active Linux firewall manager(s): %v; only active UFW is currently supported",
			detection.Active,
		)
	}

	if len(detection.Active) != 1 {
		return fmt.Errorf(
			"expected exactly one active Linux firewall manager, got %v",
			detection.Active,
		)
	}

	return nil
}
