package config

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

const maxConfigFileSize = 64 * 1024

type yamlConfig struct {
	Server struct {
		ID string `yaml:"id"`
	} `yaml:"server"`

	Repository struct {
		Provider string `yaml:"provider"`
		URL      string `yaml:"url"`
		Branch   string `yaml:"branch"`
	} `yaml:"repository"`

	PollInterval string `yaml:"poll_interval"`

	// GitHub is retained temporarily for existing installations.
	GitHub struct {
		Repository   string `yaml:"repository"`
		Branch       string `yaml:"branch"`
		PollInterval string `yaml:"poll_interval"`
	} `yaml:"github"`

	Access struct {
		GlobalMaxTTL string `yaml:"global_max_ttl"`
	} `yaml:"access"`

	Firewall struct {
		Mode                  string `yaml:"mode"`
		Backend               string `yaml:"backend"`
		PermanentAllowedPorts []struct {
			Protocol string `yaml:"protocol"`
			Port     uint16 `yaml:"port"`
		} `yaml:"permanent_allowed_ports"`
	} `yaml:"firewall"`

	State struct {
		Path string `yaml:"path"`
	} `yaml:"state"`

	Health struct {
		HeartbeatPath string  `yaml:"heartbeat_path"`
		ReaderGID     *uint32 `yaml:"reader_gid"`
	} `yaml:"health"`
}

// Load reads and validates a YAML configuration file.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open configuration file: %w", err)
	}
	defer file.Close()

	return LoadFrom(file)
}

// LoadFrom decodes and validates YAML configuration from a reader.
func LoadFrom(reader io.Reader) (Config, error) {
	if reader == nil {
		return Config{}, fmt.Errorf("configuration reader is required")
	}

	data, err := io.ReadAll(io.LimitReader(reader, maxConfigFileSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}

	if len(data) == 0 {
		return Config{}, fmt.Errorf("configuration file is empty")
	}

	if len(data) > maxConfigFileSize {
		return Config{}, fmt.Errorf(
			"configuration file exceeds %d bytes",
			maxConfigFileSize,
		)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	var raw yamlConfig
	if err := decoder.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("decode YAML configuration: %w", err)
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return Config{}, fmt.Errorf("decode YAML configuration: %w", err)
		}

		return Config{}, fmt.Errorf(
			"configuration must contain exactly one YAML document",
		)
	}

	hasNewRepository := raw.Repository.Provider != "" ||
		raw.Repository.URL != "" ||
		raw.Repository.Branch != ""

	hasLegacyGitHub := raw.GitHub.Repository != "" ||
		raw.GitHub.Branch != "" ||
		raw.GitHub.PollInterval != ""

	if hasNewRepository && hasLegacyGitHub {
		return Config{}, fmt.Errorf(
			"configure repository or legacy github settings, not both",
		)
	}

	var (
		provider      string
		repositoryURL string
		controlRepo   string
		branch        string
		pollText      string
	)

	if hasNewRepository {
		provider = strings.ToLower(strings.TrimSpace(raw.Repository.Provider))
		repositoryURL = strings.TrimSpace(raw.Repository.URL)
		branch = raw.Repository.Branch
		pollText = raw.PollInterval

		if provider == "" {
			return Config{}, fmt.Errorf("repository.provider is required")
		}

		if repositoryURL == "" {
			return Config{}, fmt.Errorf("repository.url is required")
		}

		// Keep the existing GitHub client usable until the provider factory
		// is introduced in the next migration step.
		if provider == RepositoryProviderGitHub {
			parsed, parseErr := url.Parse(repositoryURL)
			if parseErr != nil {
				return Config{}, fmt.Errorf("invalid repository.url: %w", parseErr)
			}

			parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
			if len(parts) == 2 {
				controlRepo = strings.TrimSuffix(parts[0], ".git") + "/" +
					strings.TrimSuffix(parts[1], ".git")
			}
		}
	} else {
		provider = RepositoryProviderGitHub
		controlRepo = raw.GitHub.Repository
		branch = raw.GitHub.Branch
		pollText = raw.GitHub.PollInterval
	}

	pollInterval, err := time.ParseDuration(strings.TrimSpace(pollText))
	if err != nil {
		field := "poll_interval"
		if !hasNewRepository {
			field = "github.poll_interval"
		}

		return Config{}, fmt.Errorf("invalid %s: %w", field, err)
	}

	globalMaxTTL, err := time.ParseDuration(
		strings.TrimSpace(raw.Access.GlobalMaxTTL),
	)
	if err != nil {
		return Config{}, fmt.Errorf("invalid access.global_max_ttl: %w", err)
	}

	config := Config{
		ServerID:             raw.Server.ID,
		RepositoryProvider:   provider,
		RepositoryURL:        repositoryURL,
		ControlRepo:          controlRepo,
		Branch:               branch,
		FirewallMode:         domain.FirewallMode(strings.TrimSpace(raw.Firewall.Mode)),
		LinuxFirewallBackend: strings.TrimSpace(raw.Firewall.Backend),
		PollInterval:         pollInterval,
		GlobalMaxTTL:         globalMaxTTL,
		StatePath:            raw.State.Path,
		HealthHeartbeatPath:  raw.Health.HeartbeatPath,
		HealthReaderGID:      raw.Health.ReaderGID,
	}

	for _, entry := range raw.Firewall.PermanentAllowedPorts {
		config.PermanentAllowedPorts = append(
			config.PermanentAllowedPorts,
			PermanentAllowedPort{
				Protocol: domain.Protocol(
					strings.ToLower(strings.TrimSpace(entry.Protocol)),
				),
				Port: entry.Port,
			},
		)
	}

	if err := config.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid configuration: %w", err)
	}

	return config, nil
}
