//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/credentials"
	"github.com/anderssupertec/GitGate/internal/deployment"
	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

func runWindowsAutomatedInstall(options windowsAutomatedInstallOptions) error {
	if err := ensureInstallConfigDoesNotExist(options.ConfigPath); err != nil {
		return err
	}

	firewallConfig := config.Config{
		FirewallMode:          domain.FirewallMode(options.FirewallMode),
		PermanentAllowedPorts: options.PermanentPorts,
	}
	if err := firewallConfig.Validate(); err != nil {
		return fmt.Errorf("validate Windows firewall configuration: %w", err)
	}

	bootstrapSecret, err := readWindowsInstallSecretFile(options.BootstrapTokenFile)
	if err != nil {
		return fmt.Errorf("read bootstrap token file: %w", err)
	}
	defer clearInstallSecret(bootstrapSecret)

	runtimeSecret, err := readWindowsInstallSecretFile(options.RuntimeTokenFile)
	if err != nil {
		return fmt.Errorf("read runtime token file: %w", err)
	}
	defer clearInstallSecret(runtimeSecret)

	if string(bootstrapSecret) == string(runtimeSecret) {
		return errors.New("bootstrap and runtime tokens must be different")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	httpClient := &http.Client{Timeout: 30 * time.Second}

	bootstrapper, err := newRepositoryBootstrapper(
		options.Provider,
		options.Repository,
		options.Branch,
		string(bootstrapSecret),
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize %s bootstrap provider: %w", options.Provider, err)
	}

	runtimeBootstrapper, err := newRepositoryBootstrapper(
		options.Provider,
		options.Repository,
		options.Branch,
		string(runtimeSecret),
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize %s runtime provider: %w", options.Provider, err)
	}

	if err := bootstrapper.ValidateWriteAccess(ctx); err != nil {
		return fmt.Errorf("validate %s bootstrap token: %w", options.Provider, err)
	}

	serverID, registered, err := bootstrapper.FindRegisteredServerID(
		ctx,
		options.ServerName,
	)
	if err != nil {
		return fmt.Errorf("find existing server registration: %w", err)
	}

	if !registered {
		serverID, err = generateInstallUUID()
		if err != nil {
			return fmt.Errorf("generate server ID: %w", err)
		}
	}

	if err := bootstrapper.BootstrapControlRepository(
		ctx,
		options.ServerName,
		serverID,
	); err != nil {
		return fmt.Errorf("bootstrap %s control repository: %w", options.Provider, err)
	}

	clearInstallSecret(bootstrapSecret)
	bootstrapper = nil

	if err := runtimeBootstrapper.ValidateReadAccess(ctx); err != nil {
		return fmt.Errorf("validate %s runtime token: %w", options.Provider, err)
	}
	runtimeBootstrapper = nil

	if err := credentials.WriteRepositoryRuntimeToken(
		options.Provider,
		string(runtimeSecret),
	); err != nil {
		return fmt.Errorf("save %s runtime credential: %w", options.Provider, err)
	}
	clearInstallSecret(runtimeSecret)

	repositoryURL := options.Repository
	if options.Provider == config.RepositoryProviderGitHub {
		repositoryURL = "https://github.com/" + repositoryURL
	}

	if err := writeWindowsAutomatedInstallConfig(
		options.ConfigPath,
		options.Provider,
		repositoryURL,
		options.Branch,
		serverID,
		options.FirewallMode,
		options.PermanentPorts,
	); err != nil {
		return fmt.Errorf(
			"save Windows installation configuration: %w; the runtime credential may already be saved",
			err,
		)
	}

	// Persist configuration and credentials before changing Windows Firewall.
	// If firewall preparation or service deployment fails, installation can
	// continue through the existing --resume path.
	if err := prepareWindowsFirewallForResume(
		ctx,
		firewallConfig,
		options.DisableConflictingRules,
	); err != nil {
		return fmt.Errorf(
			"prepare Windows Firewall: %w; configuration and runtime credential have been saved; after resolving the cause, retry with: gitgate install --resume",
			err,
		)
	}

	if err := deployment.Install(); err != nil {
		return fmt.Errorf(
			"deploy GitGate services: %w; configuration and runtime credential have been saved; after resolving the cause, retry with: gitgate install --resume",
			err,
		)
	}

	fmt.Println("GitGate Windows installation completed.")
	fmt.Printf("Configuration: %s\n", options.ConfigPath)
	fmt.Printf("Repository provider: %s\n", options.Provider)
	fmt.Printf("Server name: %s\n", options.ServerName)
	fmt.Printf("Server ID: %s\n", serverID)
	fmt.Printf("Control repository: %s\n", options.Repository)
	fmt.Printf("Branch: %s\n", options.Branch)
	fmt.Printf("Firewall mode: %s\n", options.FirewallMode)
	fmt.Printf("Permanent allowed ports: %d\n", len(options.PermanentPorts))
	fmt.Printf("Binary: %s\n", deployment.BinaryPath)
	fmt.Printf("Main service: %s\n", deployment.MainServiceName)
	fmt.Printf("Health service: %s\n", deployment.HealthServiceName)
	fmt.Println("Both services run as LocalSystem and have been started.")
	fmt.Println("The bootstrap token was not saved.")

	return nil
}

func readWindowsInstallSecretFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	if info.Size() <= 0 || info.Size() > 1024*1024 {
		return nil, fmt.Errorf("%q has an invalid size", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	data = []byte(strings.TrimSpace(string(data)))
	if len(data) == 0 {
		clearInstallSecret(data)
		return nil, errors.New("token file is empty")
	}

	for _, value := range data {
		if value == 0 {
			clearInstallSecret(data)
			return nil, errors.New("token file contains a NUL byte")
		}
	}

	return data, nil
}

func writeWindowsAutomatedInstallConfig(
	path string,
	provider string,
	repositoryURL string,
	branch string,
	serverID string,
	mode string,
	ports []config.PermanentAllowedPort,
) error {
	if !strings.EqualFold(filepath.Clean(path), filepath.Clean(deployment.ConfigPath)) {
		return fmt.Errorf("Windows configuration path must be %s", deployment.ConfigPath)
	}

	if err := ensureInstallConfigDoesNotExist(path); err != nil {
		return err
	}
	if err := validateRepositoryProvider(provider); err != nil {
		return err
	}
	if mode != string(domain.FirewallModePreserve) &&
		mode != string(domain.FirewallModeSecure) {
		return fmt.Errorf("unsupported firewall mode %q", mode)
	}

	var cfg installCommandConfig
	cfg.Server.ID = serverID
	cfg.Repository.Provider = provider
	cfg.Repository.URL = repositoryURL
	cfg.Repository.Branch = branch
	cfg.PollInterval = "30s"
	cfg.Access.GlobalMaxTTL = "24h"
	cfg.Firewall.Mode = mode
	cfg.State.Path = filepath.Join(deployment.DataDirectory, "state.jsonl")

	for _, entry := range ports {
		cfg.Firewall.PermanentAllowedPorts = append(
			cfg.Firewall.PermanentAllowedPorts,
			struct {
				Protocol string `yaml:"protocol"`
				Port     uint16 `yaml:"port"`
			}{
				Protocol: string(entry.Protocol),
				Port:     entry.Port,
			},
		)
	}

	data, err := yaml.Marshal(&cfg)
	if err != nil {
		return fmt.Errorf("encode Windows configuration YAML: %w", err)
	}

	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create Windows configuration directory: %w", err)
	}

	tempFile, err := os.CreateTemp(directory, ".gitgate-config-*")
	if err != nil {
		return fmt.Errorf("create temporary Windows configuration: %w", err)
	}

	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if err := tempFile.Chmod(0600); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set temporary configuration permissions: %w", err)
	}
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temporary configuration: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync temporary configuration: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temporary configuration: %w", err)
	}

	if err := os.Link(tempPath, path); err != nil {
		return fmt.Errorf("install configuration without overwriting: %w", err)
	}

	if _, err := config.Load(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("validate generated Windows configuration: %w", err)
	}

	return nil
}
