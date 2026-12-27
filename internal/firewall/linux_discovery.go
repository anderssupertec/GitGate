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
	LinuxFirewallNFTables    LinuxFirewallManager = "nftables"
	LinuxFirewallIPTables    LinuxFirewallManager = "iptables"
	LinuxFirewallIPTablesNFT LinuxFirewallManager = "iptables-nft"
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

// DetectLinuxFirewall detects the Linux packet-filter implementation.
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

	iptablesAvailable := commandAvailable(runner, "iptables")
	nftAvailable := commandAvailable(runner, "nft")

	if iptablesAvailable {
		result.Available = append(
			result.Available,
			LinuxFirewallIPTables,
			LinuxFirewallIPTablesNFT,
		)

		output, err := runner.Run(ctx, "iptables", "-V")
		if err != nil {
			result.ProbeErrors = append(
				result.ProbeErrors,
				formatProbeError("iptables -V", output, err),
			)
		} else {
			manager, err := parseIPTablesBackend(string(output))
			if err != nil {
				result.ProbeErrors = append(
					result.ProbeErrors,
					err.Error(),
				)
			} else {
				result.Active = append(result.Active, manager)
			}
		}
	}

	if !iptablesAvailable && nftAvailable {
		result.Available = append(
			result.Available,
			LinuxFirewallNFTables,
		)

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

	result.Ambiguous = len(result.Active) > 1

	return result, nil
}

func parseIPTablesBackend(output string) (LinuxFirewallManager, error) {
	value := strings.ToLower(strings.TrimSpace(output))

	switch {
	case strings.Contains(value, "(nf_tables)"):
		return LinuxFirewallIPTablesNFT, nil

	case strings.Contains(value, "(legacy)"):
		return LinuxFirewallIPTables, nil

	default:
		return "", fmt.Errorf(
			"iptables -V returned an unrecognized backend: %q",
			strings.TrimSpace(output),
		)
	}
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
			"multiple active Linux firewall implementations detected: %v",
			d.Active,
		)
	}

	if len(d.Active) == 0 {
		return errors.New(
			"no active Linux firewall implementation detected",
		)
	}

	return nil
}
