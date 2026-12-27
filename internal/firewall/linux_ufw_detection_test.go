package firewall

import (
	"strings"
	"testing"
)

func TestValidateLinuxUFWBackendAcceptsUFW(t *testing.T) {
	detection := LinuxFirewallDetection{
		Available: []LinuxFirewallManager{
			LinuxFirewallUFW,
			LinuxFirewallNFTables,
		},
		Active: []LinuxFirewallManager{
			LinuxFirewallUFW,
		},
	}

	if err := ValidateLinuxUFWBackend(detection); err != nil {
		t.Fatalf("ValidateLinuxUFWBackend() error = %v", err)
	}
}

func TestValidateLinuxUFWBackendRejectsFirewalld(t *testing.T) {
	detection := LinuxFirewallDetection{
		Available: []LinuxFirewallManager{
			LinuxFirewallFirewalld,
		},
		Active: []LinuxFirewallManager{
			LinuxFirewallFirewalld,
		},
	}

	err := ValidateLinuxUFWBackend(detection)
	if err == nil {
		t.Fatal("expected firewalld to be rejected")
	}

	if !strings.Contains(err.Error(), "only active UFW") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateLinuxUFWBackendRejectsNativeNFTables(t *testing.T) {
	detection := LinuxFirewallDetection{
		Available: []LinuxFirewallManager{
			LinuxFirewallNFTables,
		},
		Active: []LinuxFirewallManager{
			LinuxFirewallNFTables,
		},
	}

	err := ValidateLinuxUFWBackend(detection)
	if err == nil {
		t.Fatal("expected native nftables to be rejected")
	}

	if !strings.Contains(err.Error(), "only active UFW") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateLinuxUFWBackendRejectsNoActiveManager(t *testing.T) {
	detection := LinuxFirewallDetection{
		Available: []LinuxFirewallManager{
			LinuxFirewallUFW,
		},
	}

	if err := ValidateLinuxUFWBackend(detection); err == nil {
		t.Fatal("expected inactive firewall to be rejected")
	}
}

func TestValidateLinuxUFWBackendRejectsAmbiguousManagers(t *testing.T) {
	detection := LinuxFirewallDetection{
		Active: []LinuxFirewallManager{
			LinuxFirewallUFW,
			LinuxFirewallFirewalld,
		},
		Ambiguous: true,
	}

	if err := ValidateLinuxUFWBackend(detection); err == nil {
		t.Fatal("expected ambiguous firewall configuration to be rejected")
	}
}

func TestValidateLinuxUFWBackendRejectsProbeErrors(t *testing.T) {
	detection := LinuxFirewallDetection{
		Active: []LinuxFirewallManager{
			LinuxFirewallUFW,
		},
		ProbeErrors: []string{
			"firewall probe failed",
		},
	}

	if err := ValidateLinuxUFWBackend(detection); err == nil {
		t.Fatal("expected incomplete detection to be rejected")
	}
}
