package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const (
	LinuxFirewallBackendNFTables    = "nftables"
	LinuxFirewallBackendIPTables    = "iptables"
	LinuxFirewallBackendIPTablesNFT = "iptables-nft"
)

// PermanentAllowedPort describes a permanent inbound firewall permission.
type PermanentAllowedPort struct {
	Protocol domain.Protocol
	Port     uint16
}

// Config contains the runtime configuration of GitGate.
type Config struct {
	ServerID    string
	ControlRepo string
	Branch      string

	FirewallMode          domain.FirewallMode
	LinuxFirewallBackend  string
	PermanentAllowedPorts []PermanentAllowedPort

	PollInterval time.Duration
	GlobalMaxTTL time.Duration
	StatePath    string

	HealthHeartbeatPath string
	HealthReaderGID     *uint32
}

// EffectiveHeartbeatPath returns the configured heartbeat path.
// If no separate path is configured, it preserves the legacy location.
func (c Config) EffectiveHeartbeatPath() string {
	if strings.TrimSpace(c.HealthHeartbeatPath) != "" {
		return c.HealthHeartbeatPath
	}

	return c.StatePath + ".heartbeat"
}

// Validate checks whether the runtime configuration is valid.
func (c Config) Validate() error {
	if !isUUIDv4(c.ServerID) {
		return errors.New("server ID must be a valid UUIDv4")
	}

	if err := validateControlRepo(c.ControlRepo); err != nil {
		return err
	}

	if strings.TrimSpace(c.Branch) == "" {
		return errors.New("GitHub branch is required")
	}

	if strings.TrimSpace(c.Branch) != c.Branch {
		return errors.New("GitHub branch must not contain surrounding whitespace")
	}

	switch c.FirewallMode {
	case domain.FirewallModePreserve, domain.FirewallModeSecure:
	default:
		return fmt.Errorf("unsupported firewall mode %q", c.FirewallMode)
	}

	switch c.LinuxFirewallBackend {
	case "":
		// Empty is permitted for configurations that do not use Linux.
	case LinuxFirewallBackendNFTables,
		LinuxFirewallBackendIPTables,
		LinuxFirewallBackendIPTablesNFT:
	default:
		return fmt.Errorf(
			"unsupported Linux firewall backend %q",
			c.LinuxFirewallBackend,
		)
	}

	if c.PollInterval <= 0 {
		return errors.New("poll interval must be greater than zero")
	}

	if c.GlobalMaxTTL <= 0 {
		return errors.New("global maximum TTL must be greater than zero")
	}

	if strings.TrimSpace(c.StatePath) == "" {
		return errors.New("state path is required")
	}

	if c.HealthHeartbeatPath != "" {
		if strings.TrimSpace(c.HealthHeartbeatPath) == "" {
			return errors.New("health heartbeat path must not be empty")
		}

		if strings.TrimSpace(c.HealthHeartbeatPath) != c.HealthHeartbeatPath {
			return errors.New(
				"health heartbeat path must not contain surrounding whitespace",
			)
		}
	}

	seenPorts := make(map[PermanentAllowedPort]struct{}, len(c.PermanentAllowedPorts))

	for _, entry := range c.PermanentAllowedPorts {
		switch entry.Protocol {
		case domain.ProtocolTCP, domain.ProtocolUDP:
		default:
			return fmt.Errorf("unsupported permanent port protocol %q", entry.Protocol)
		}

		if entry.Port == 0 {
			return errors.New("permanent port must be between 1 and 65535")
		}

		if _, exists := seenPorts[entry]; exists {
			return fmt.Errorf(
				"duplicate permanent port %s/%d",
				entry.Protocol,
				entry.Port,
			)
		}

		seenPorts[entry] = struct{}{}
	}

	return nil
}

func validateControlRepo(repository string) error {
	if strings.TrimSpace(repository) != repository {
		return errors.New("control repository must not contain surrounding whitespace")
	}

	parts := strings.Split(repository, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("control repository must use owner/repository format")
	}

	if strings.ContainsAny(repository, " \t\r\n") {
		return errors.New("control repository must not contain whitespace")
	}

	return nil
}

func isUUIDv4(value string) bool {
	if len(value) != 36 {
		return false
	}

	for i := 0; i < len(value); i++ {
		switch i {
		case 8, 13, 18, 23:
			if value[i] != '-' {
				return false
			}
		default:
			if !isHex(value[i]) {
				return false
			}
		}
	}

	if value[14] != '4' {
		return false
	}

	switch value[19] {
	case '8', '9', 'a', 'A', 'b', 'B':
		return true
	default:
		return false
	}
}

func isHex(char byte) bool {
	return (char >= '0' && char <= '9') ||
		(char >= 'a' && char <= 'f') ||
		(char >= 'A' && char <= 'F')
}
