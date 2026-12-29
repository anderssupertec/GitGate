//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"golang.org/x/term"
)

func prepareWindowsFirewallForResume(
	ctx context.Context,
	cfg config.Config,
	explicitApproval bool,
) error {
	if cfg.FirewallMode != domain.FirewallModeSecure {
		if explicitApproval {
			return errors.New(
				"--disable-conflicting-firewall-rules is only applicable to Secure Mode",
			)
		}
		return nil
	}

	conflicts, err := firewall.AuditWindowsFirewallConflicts(ctx)
	if err != nil {
		return fmt.Errorf("audit active inbound Allow rules: %w", err)
	}

	if len(conflicts) == 0 {
		fmt.Println("Windows Firewall audit: no conflicting local inbound Allow rules.")
		return nil
	}

	fmt.Println()
	fmt.Println("The following active Windows Firewall inbound Allow rules conflict with Secure Mode:")
	for _, conflict := range conflicts {
		fmt.Printf(
			"  Name: %s\n  Rule: %s\n  Profiles: %s\n\n",
			conflict.Name,
			conflict.DisplayName,
			strings.Join(conflict.Profiles, ", "),
		)
	}

	if !explicitApproval {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New(
				"conflicting Windows Firewall rules require approval; rerun with --disable-conflicting-firewall-rules for non-interactive installation",
			)
		}

		fmt.Print("Disable these rules for GitGate Secure Mode? [y/N]: ")

		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read Windows Firewall approval: %w", err)
		}

		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
			// Explicit interactive approval received.
		default:
			return errors.New("Windows Firewall changes were not approved; deployment aborted")
		}
	} else {
		fmt.Println("Conflicting-rule disabling explicitly approved by --disable-conflicting-firewall-rules.")
	}

	if err := firewall.DisableWindowsFirewallConflictsResumable(
		ctx,
		conflicts,
		firewall.WindowsFirewallConflictBackupPath,
	); err != nil {
		return fmt.Errorf("disable approved Windows Firewall conflicts: %w", err)
	}

	fmt.Printf(
		"Conflicting rules disabled. Original rule information saved to %s\n",
		firewall.WindowsFirewallConflictBackupPath,
	)

	return nil
}
