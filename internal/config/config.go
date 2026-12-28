package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const (
	LinuxFirewallBackendNFTables    = "nftables"
	LinuxFirewallBackendIPTables    = "iptables"
	LinuxFirewallBackendIPTablesNFT = "iptables-nft"
)

const (
	RepositoryProviderGitHub    = "github"
	RepositoryProviderGitLab    = "gitlab"
	RepositoryProviderGitea     = "gitea"
	RepositoryProviderForgejo   = "forgejo"
	RepositoryProviderBitbucket = "bitbucket"
)

// PermanentAllowedPort describes a permanent inbound firewall permission.
type PermanentAllowedPort struct {
	Protocol domain.Protocol
	Port     uint16
}

// Config contains the runtime configuration of GitGate.
type Config struct {
	ServerID string

	RepositoryProvider string
	RepositoryURL      string

	// ControlRepo remains for compatibility with the current GitHub client
	// and legacy configurations.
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

// EffectiveRepositoryProvider returns the configured provider.
// An empty provider is treated as GitHub for legacy configurations.
func (c Config) EffectiveRepositoryProvider() string {
	if c.RepositoryProvider == "" {
		return RepositoryProviderGitHub
	}

	return strings.ToLower(strings.TrimSpace(c.RepositoryProvider))
}

// EffectiveRepositoryURL returns the configured repository URL.
// Legacy GitHub owner/repository settings are converted to a GitHub URL.
func (c Config) EffectiveRepositoryURL() string {
	if c.RepositoryURL != "" {
		return c.RepositoryURL
	}

	if c.ControlRepo != "" {
		return "https://github.com/" + c.ControlRepo
	}

	return ""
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

	if err := validateRepositorySettings(c); err != nil {
		return err
	}

	if strings.TrimSpace(c.Branch) == "" {
		return errors.New("repository branch is required")
	}

	if strings.TrimSpace(c.Branch) != c.Branch {
		return errors.New("repository branch must not contain surrounding whitespace")
	}

	switch c.FirewallMode {
	case domain.FirewallModePreserve, domain.FirewallModeSecure:
	default:
		return fmt.Errorf("unsupported firewall mode %q", c.FirewallMode)
	}

	switch c.LinuxFirewallBackend {
	case "":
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

func validateRepositorySettings(c Config) error {
	provider := c.EffectiveRepositoryProvider()

	switch provider {
	case RepositoryProviderGitHub,
		RepositoryProviderGitLab,
		RepositoryProviderGitea,
		RepositoryProviderForgejo,
		RepositoryProviderBitbucket:
	default:
		return fmt.Errorf("unsupported repository provider %q", provider)
	}

	if c.RepositoryURL == "" {
		if provider != RepositoryProviderGitHub {
			return errors.New("repository URL is required")
		}

		return validateControlRepo(c.ControlRepo)
	}

	if provider != RepositoryProviderGitHub && c.ControlRepo != "" {
		return errors.New("legacy GitHub repository setting cannot be used with this provider")
	}

	if strings.TrimSpace(c.RepositoryURL) != c.RepositoryURL {
		return errors.New("repository URL must not contain surrounding whitespace")
	}

	parsed, err := url.Parse(c.RepositoryURL)
	if err != nil {
		return fmt.Errorf("invalid repository URL: %w", err)
	}

	if (parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return errors.New(
			"repository URL must be an absolute HTTP or HTTPS URL without credentials, query or fragment",
		)
	}

	if strings.ContainsAny(parsed.Path, " \t\r\n") {
		return errors.New("repository URL must not contain whitespace")
	}

	parts := strings.Split(strings.Trim(parsed.EscapedPath(), "/"), "/")
	if len(parts) < 2 {
		return errors.New(
			"repository URL must include an organization or owner and repository name",
		)
	}

	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return errors.New("repository URL contains an invalid path")
		}
	}

	if provider == RepositoryProviderGitHub && len(parts) != 2 {
		return errors.New("GitHub repository URL must use /owner/repository format")
	}

	if provider == RepositoryProviderGitHub && c.ControlRepo != "" {
		expected := strings.TrimSuffix(parts[0], ".git") + "/" +
			strings.TrimSuffix(parts[1], ".git")

		if c.ControlRepo != expected {
			return errors.New(
				"GitHub repository URL does not match the legacy repository setting",
			)
		}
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
