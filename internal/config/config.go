package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// Config contains the runtime configuration of GitGate.
type Config struct {
	ServerID    string
	ControlRepo string
	Token       string

	FirewallMode domain.FirewallMode

	PollInterval time.Duration
	StatePath    string
}

// Validate checks whether the runtime configuration is valid.
func (c Config) Validate() error {
	if !isUUIDv4(c.ServerID) {
		return errors.New("server ID must be a valid UUIDv4")
	}

	if err := validateControlRepo(c.ControlRepo); err != nil {
		return err
	}

	if strings.TrimSpace(c.Token) == "" {
		return errors.New("GitHub token is required")
	}

	switch c.FirewallMode {
	case domain.FirewallModePreserve, domain.FirewallModeSecure:
	default:
		return fmt.Errorf("unsupported firewall mode %q", c.FirewallMode)
	}

	if c.PollInterval <= 0 {
		return errors.New("poll interval must be greater than zero")
	}

	if strings.TrimSpace(c.StatePath) == "" {
		return errors.New("state path is required")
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
