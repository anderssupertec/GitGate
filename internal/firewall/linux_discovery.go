package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

type LinuxFirewallManager string

const (
	LinuxFirewallNFTables  LinuxFirewallManager = "nftables"
	LinuxFirewallUFW       LinuxFirewallManager = "ufw"
	LinuxFirewallFirewalld LinuxFirewallManager = "firewalld"
)

type LinuxFirewallDetection struct {
	Available   []LinuxFirewallManager
	Active      []LinuxFirewallManager
	ProbeErrors []string
	Ambiguous   bool
}

type linuxCommandRunner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type systemLinuxCommandRunner struct{}

func (systemLinuxCommandRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

func (systemLinuxCommandRunner) Run(
	ctx context.Context,
	name string,
	args ...string,
) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// DetectLinuxFirewall detects available and active Linux firewall managers.
// It performs read-only commands and never changes firewall configuration.
func DetectLinuxFirewall(ctx context.Context) (LinuxFirewallDetection, error) {
	if runtime.GOOS != "linux" {
		return LinuxFirewallDetection{}, errors.New(
			"Linux firewall discovery is available only on Linux",
		)
	}

	return detectLinuxFirewall(ctx, systemLinuxCommandRunner{})
}

func detectLinuxFirewall(
	ctx context.Context,
	runner linuxCommandRunner,
) (LinuxFirewallDetection, error) {
	if ctx == nil {
		return LinuxFirewallDetection{}, errors.New("context is required")
	}
	if runner == nil {
		return LinuxFirewallDetection{}, errors.New("command runner is required")
	}

	result := LinuxFirewallDetection{}

	ufwAvailable := commandAvailable(runner, "ufw")
	firewalldAvailable := commandAvailable(runner, "firewall-cmd")
	nftAvailable := commandAvailable(runner, "nft")

	if ufwAvailable {
		result.Available = append(result.Available, LinuxFirewallUFW)

		output, err := runner.Run(ctx, "ufw", "status")
		if err != nil {
			result.ProbeErrors = append(
				result.ProbeErrors,
				formatProbeError("ufw status", output, err),
			)
		} else {
			status := strings.ToLower(strings.TrimSpace(string(output)))

			switch {
			case strings.Contains(status, "status: active"):
				result.Active = append(result.Active, LinuxFirewallUFW)

			case strings.Contains(status, "status: inactive"):
				// UFW is installed but inactive.

			default:
				result.ProbeErrors = append(
					result.ProbeErrors,
					fmt.Sprintf(
						"ufw status returned an unrecognized response: %q",
						strings.TrimSpace(string(output)),
					),
				)
			}
		}
	}

	if firewalldAvailable {
		result.Available = append(
			result.Available,
			LinuxFirewallFirewalld,
		)

		output, err := runner.Run(ctx, "firewall-cmd", "--state")
		if err != nil {
			result.ProbeErrors = append(
				result.ProbeErrors,
				formatProbeError("firewall-cmd --state", output, err),
			)
		} else {
			state := strings.ToLower(strings.TrimSpace(string(output)))

			switch state {
			case "running":
				result.Active = append(
					result.Active,
					LinuxFirewallFirewalld,
				)

			case "not running":
				// firewalld is installed but inactive.

			default:
				result.ProbeErrors = append(
					result.ProbeErrors,
					fmt.Sprintf(
						"firewall-cmd --state returned an unrecognized response: %q",
						strings.TrimSpace(string(output)),
					),
				)
			}
		}
	}

	// UFW and firewalld may use nftables internally. If either is active,
	// do not classify its underlying nftables ruleset as a separate manager.
	managedByFrontend := containsManager(
		result.Active,
		LinuxFirewallUFW,
	) || containsManager(
		result.Active,
		LinuxFirewallFirewalld,
	)

	if nftAvailable {
		result.Available = append(
			result.Available,
			LinuxFirewallNFTables,
		)

		if !managedByFrontend {
			output, err := runner.Run(ctx, "nft", "list", "ruleset")
			if err != nil {
				result.ProbeErrors = append(
					result.ProbeErrors,
					formatProbeError("nft list ruleset", output, err),
				)
			} else if strings.TrimSpace(string(output)) != "" {
				result.Active = append(
					result.Active,
					LinuxFirewallNFTables,
				)
			}
		}
	}

	result.Ambiguous = len(result.Active) > 1

	return result, nil
}

func formatProbeError(
	command string,
	output []byte,
	err error,
) string {
	message := fmt.Sprintf("%s failed: %v", command, err)

	if details := strings.TrimSpace(string(output)); details != "" {
		message += ": " + details
	}

	return message
}

func commandAvailable(
	runner linuxCommandRunner,
	name string,
) bool {
	_, err := runner.LookPath(name)
	return err == nil
}

func containsManager(
	managers []LinuxFirewallManager,
	target LinuxFirewallManager,
) bool {
	for _, manager := range managers {
		if manager == target {
			return true
		}
	}

	return false
}

func (d LinuxFirewallDetection) Validate() error {
	if len(d.ProbeErrors) > 0 {
		return fmt.Errorf(
			"Linux firewall detection incomplete: %s",
			strings.Join(d.ProbeErrors, "; "),
		)
	}

	if d.Ambiguous {
		return fmt.Errorf(
			"multiple active Linux firewall managers detected: %v",
			d.Active,
		)
	}

	if len(d.Active) == 0 {
		return errors.New("no active Linux firewall manager detected")
	}

	return nil
}
