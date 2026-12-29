package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/credentials"
	"github.com/anderssupertec/GitGate/internal/deployment"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"gopkg.in/yaml.v3"
)

type installCommandConfig struct {
	Server struct {
		ID string `yaml:"id"`
	} `yaml:"server"`

	Repository struct {
		Provider string `yaml:"provider"`
		URL      string `yaml:"url"`
		Branch   string `yaml:"branch"`
	} `yaml:"repository"`

	PollInterval string `yaml:"poll_interval"`

	Access struct {
		GlobalMaxTTL string `yaml:"global_max_ttl"`
	} `yaml:"access"`

	Firewall struct {
		Mode                  string `yaml:"mode"`
		Backend               string `yaml:"backend"`
		PermanentAllowedPorts []struct {
			Protocol string `yaml:"protocol"`
			Port     uint16 `yaml:"port"`
		} `yaml:"permanent_allowed_ports,omitempty"`
	} `yaml:"firewall"`

	State struct {
		Path string `yaml:"path"`
	} `yaml:"state"`
}

type windowsAutomatedInstallOptions struct {
	ConfigPath              string
	Provider                string
	Repository              string
	Branch                  string
	ServerName              string
	FirewallMode            string
	PermanentPorts          []config.PermanentAllowedPort
	BootstrapTokenFile      string
	RuntimeTokenFile        string
	DisableConflictingRules bool
}

func runInstallCommand(args []string) error {
	flags := flag.NewFlagSet("gitgate install", flag.ContinueOnError)
	flags.SetOutput(os.Stdout)

	configPath := flags.String("config", deployment.ConfigPath, "configuration file path")
	provider := flags.String(
		"provider",
		config.RepositoryProviderGitHub,
		"repository provider: github, gitlab, gitea, forgejo or bitbucket",
	)
	repositoryValue := flags.String(
		"repository",
		"",
		"control repository: GitHub owner/repository; other providers use an absolute repository URL",
	)
	branch := flags.String("branch", "main", "control repository branch")
	serverName := flags.String("server-name", "", "server registration name (default: system hostname)")
	firewallMode := flags.String("firewall-mode", "", "firewall mode: preserve or secure (required for automated installation)")
	permanentPorts := flags.String("permanent-allowed-ports", "", "permanent inbound ports, comma-separated (for example: 22/tcp,443/tcp)")
	bootstrapToken := flags.String("bootstrap-token-file", "", "file containing the temporary repository read/write token")
	runtimeToken := flags.String("runtime-token-file", "", "file containing the repository runtime read-only token")
	resume := flags.Bool("resume", false, "resume deployment using the existing configuration and runtime credential")
	disableConflictingRules := flags.Bool(
		"disable-conflicting-firewall-rules",
		false,
		"explicitly approve disabling conflicting Windows Firewall rules",
	)

	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), `Usage:
  gitgate install [options]

Interactive installation:
  gitgate install

Automated Linux installation:
  gitgate install --provider github --repository owner/repository \
    --branch main --firewall-mode secure \
    --bootstrap-token-file /run/secrets/gitgate-bootstrap.txt \
    --runtime-token-file /run/secrets/gitgate-runtime.txt

Automated Windows installation:
  gitgate install --provider github --repository owner/repository \
    --branch main --firewall-mode secure \
    --bootstrap-token-file C:\secrets\gitgate-bootstrap.txt \
    --runtime-token-file C:\secrets\gitgate-runtime.txt

Automated Windows Secure Mode with explicit approval:
  gitgate install --provider github --repository owner/repository \
    --firewall-mode secure --disable-conflicting-firewall-rules \
    --bootstrap-token-file C:\secrets\bootstrap.txt \
    --runtime-token-file C:\secrets\runtime.txt

Resume an interrupted deployment:
  gitgate install --resume

Options:`)
		flags.PrintDefaults()
		fmt.Fprintln(flags.Output(), `
Notes:
  --provider supports github, gitlab, gitea, forgejo and bitbucket.
  For GitHub, --repository uses owner/repository format.
  For GitLab, Gitea, Forgejo and Bitbucket, --repository must be an
  absolute HTTP or HTTPS repository URL.
  --firewall-mode is mandatory for automated installation.
  The bootstrap token must have repository read/write access.
  The runtime token must have repository read access only.
  Tokens are read from files and are never accepted as command-line values.
  Linux token files must not grant group or other permissions.
  On Windows, protect token files with Windows ACLs.
  Secure Mode applies its default-deny policy when the service starts.
  Existing firewall permissions may change. Include management ports, such
  as SSH, in --permanent-allowed-ports when they must remain accessible.
  Each allowed inbound port makes the server more visible and increases
  its attack surface. Only allow ports that must be publicly reachable.
  Automated Linux installation uses:
  /etc/gitgate/gitgate.yaml.
  Windows deployment uses:
  C:\ProgramData\GitGate\gitgate.yaml
  Windows runtime credentials are encrypted with machine-scope DPAPI.
  Windows Secure Mode audits active inbound Allow rules.
  Conflicting local rules require explicit approval before they are disabled.
  Their original identities and profiles are saved to:
  C:\ProgramData\GitGate\data\firewall-conflicts.json
  Interactive installation asks for confirmation. Non-interactive
  installation must use --disable-conflicting-firewall-rules.
  --disable-conflicting-firewall-rules is supported only on Windows.
  --resume retries deployment using the existing configuration and
  runtime credential.

Examples:
  gitgate install

Automated Linux installation:
  gitgate install --provider github \
    --repository organization/gitgate-control --branch main \
    --firewall-mode preserve \
    --bootstrap-token-file /run/secrets/bootstrap-token.txt \
    --runtime-token-file /run/secrets/runtime-token.txt

Automated Linux installation with GitLab:
  gitgate install --provider gitlab \
    --repository https://gitlab.example.com/group/control \
    --firewall-mode secure --permanent-allowed-ports 443/tcp \
    --bootstrap-token-file /run/secrets/bootstrap-token.txt \
    --runtime-token-file /run/secrets/runtime-token.txt

Automated Windows installation:
  gitgate install --provider github \
    --repository organization/gitgate-control --branch main \
    --firewall-mode preserve \
    --bootstrap-token-file C:\secrets\bootstrap-token.txt \
    --runtime-token-file C:\secrets\runtime-token.txt

Automated Windows Secure Mode with explicit approval:
  gitgate install --provider gitlab \
    --repository https://gitlab.example.com/group/control \
    --firewall-mode secure --permanent-allowed-ports 443/tcp \
    --disable-conflicting-firewall-rules \
    --bootstrap-token-file C:\secrets\bootstrap-token.txt \
    --runtime-token-file C:\secrets\runtime-token.txt

Resume:
  gitgate install --resume`)
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected install arguments: %v", flags.Args())
	}

	if *disableConflictingRules && runtime.GOOS != "windows" {
		return errors.New(
			"--disable-conflicting-firewall-rules is supported only on Windows",
		)
	}

	if *resume {
		if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
			return errors.New("--resume is supported only on Linux and Windows")
		}

		expectedConfigPath := filepath.Clean(deployment.ConfigPath)
		actualConfigPath := filepath.Clean(*configPath)
		if runtime.GOOS == "windows" {
			if !strings.EqualFold(actualConfigPath, expectedConfigPath) {
				return fmt.Errorf("--resume requires --config %s", deployment.ConfigPath)
			}
		} else if actualConfigPath != expectedConfigPath {
			return fmt.Errorf("--resume requires --config %s", deployment.ConfigPath)
		}

		if *repositoryValue != "" ||
			*serverName != "" ||
			*firewallMode != "" ||
			*permanentPorts != "" ||
			*bootstrapToken != "" ||
			*runtimeToken != "" ||
			*provider != config.RepositoryProviderGitHub ||
			*branch != "main" {
			return errors.New("--resume cannot be combined with installation bootstrap options")
		}

		if runtime.GOOS == "windows" {
			cfg, err := config.Load(*configPath)
			if err != nil {
				return fmt.Errorf("validate existing Windows configuration: %w", err)
			}

			if _, err := credentials.ReadRepositoryRuntimeToken(
				cfg.EffectiveRepositoryProvider(),
			); err != nil {
				return fmt.Errorf(
					"read existing %s runtime credential: %w",
					cfg.EffectiveRepositoryProvider(),
					err,
				)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			if err := prepareWindowsFirewallForResume(
				ctx,
				cfg,
				*disableConflictingRules,
			); err != nil {
				return fmt.Errorf("prepare Windows Firewall for deployment: %w", err)
			}
		}

		if err := deployment.Install(); err != nil {
			return fmt.Errorf("resume GitGate deployment: %w", err)
		}

		fmt.Println("GitGate deployment resumed successfully.")
		fmt.Printf("Binary: %s\n", deployment.BinaryPath)

		if runtime.GOOS == "windows" {
			fmt.Printf("Main service: %s\n", deployment.MainServiceName)
			fmt.Printf("Health service: %s\n", deployment.HealthServiceName)
		} else {
			fmt.Println("Main service: gitgate.service")
			fmt.Println("Health service: gitgate-health.service")
		}

		fmt.Println("Both GitGate services have been enabled and started.")
		return nil
	}

	providerName := strings.ToLower(strings.TrimSpace(*provider))

	automated := *repositoryValue != "" ||
		*serverName != "" ||
		*firewallMode != "" ||
		*permanentPorts != "" ||
		*bootstrapToken != "" ||
		*runtimeToken != "" ||
		*disableConflictingRules ||
		providerName != config.RepositoryProviderGitHub ||
		*branch != "main"

	if !automated {
		return runInstall(args)
	}

	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return fmt.Errorf("automated installation is not supported on %s", runtime.GOOS)
	}

	if err := validateRepositoryProvider(providerName); err != nil {
		return err
	}

	if *repositoryValue == "" {
		return errors.New("--repository is required for automated installation")
	}
	if *branch == "" || strings.TrimSpace(*branch) != *branch {
		return errors.New("--branch must be non-empty and must not contain surrounding whitespace")
	}
	if *firewallMode != string(domain.FirewallModePreserve) &&
		*firewallMode != string(domain.FirewallModeSecure) {
		return errors.New("--firewall-mode is required and must be preserve or secure")
	}
	if *bootstrapToken == "" {
		return errors.New("--bootstrap-token-file is required for automated installation")
	}
	if *runtimeToken == "" {
		return errors.New("--runtime-token-file is required for automated installation")
	}
	if strings.TrimSpace(*configPath) == "" {
		return errors.New("--config must not be empty")
	}

	expectedConfigPath := filepath.Clean(deployment.ConfigPath)
	actualConfigPath := filepath.Clean(*configPath)
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(actualConfigPath, expectedConfigPath) {
			return fmt.Errorf("automated Windows installation requires --config %s", deployment.ConfigPath)
		}
	} else if actualConfigPath != expectedConfigPath {
		return fmt.Errorf("automated Linux installation requires --config %s", deployment.ConfigPath)
	}

	if providerName == config.RepositoryProviderGitHub {
		if err := validateInstallRepository(*repositoryValue); err != nil {
			return err
		}
	} else {
		if err := validateInstallRepositoryURL(*repositoryValue); err != nil {
			return err
		}
	}

	ports, err := parseInstallPermanentPorts(*permanentPorts)
	if err != nil {
		return err
	}

	if err := ensureInstallConfigDoesNotExist(*configPath); err != nil {
		return err
	}

	name := strings.TrimSpace(*serverName)
	if name == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("get server hostname: %w", err)
		}
		name = strings.TrimSpace(hostname)
	}
	if name == "" {
		return errors.New("server name is empty; specify --server-name")
	}

	if runtime.GOOS == "windows" {
		return runWindowsAutomatedInstall(windowsAutomatedInstallOptions{
			ConfigPath:              *configPath,
			Provider:                providerName,
			Repository:              *repositoryValue,
			Branch:                  *branch,
			ServerName:              name,
			FirewallMode:            *firewallMode,
			PermanentPorts:          ports,
			BootstrapTokenFile:      *bootstrapToken,
			RuntimeTokenFile:        *runtimeToken,
			DisableConflictingRules: *disableConflictingRules,
		})
	}

	bootstrapSecret, err := readInstallSecretFile(*bootstrapToken)
	if err != nil {
		return fmt.Errorf("read bootstrap token file: %w", err)
	}
	defer clearInstallSecret(bootstrapSecret)

	runtimeSecret, err := readInstallSecretFile(*runtimeToken)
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
		providerName,
		*repositoryValue,
		*branch,
		string(bootstrapSecret),
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize %s bootstrap provider: %w", providerName, err)
	}

	runtimeBootstrapper, err := newRepositoryBootstrapper(
		providerName,
		*repositoryValue,
		*branch,
		string(runtimeSecret),
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize %s runtime provider: %w", providerName, err)
	}

	if err := bootstrapper.ValidateWriteAccess(ctx); err != nil {
		return fmt.Errorf("validate %s bootstrap token: %w", providerName, err)
	}

	serverID, registered, err := bootstrapper.FindRegisteredServerID(ctx, name)
	if err != nil {
		return fmt.Errorf("find existing server registration: %w", err)
	}
	if !registered {
		serverID, err = generateInstallUUID()
		if err != nil {
			return fmt.Errorf("generate server ID: %w", err)
		}
	}

	if err := bootstrapper.BootstrapControlRepository(ctx, name, serverID); err != nil {
		return fmt.Errorf("bootstrap %s control repository: %w", providerName, err)
	}

	clearInstallSecret(bootstrapSecret)
	bootstrapper = nil

	if err := runtimeBootstrapper.ValidateReadAccess(ctx); err != nil {
		return fmt.Errorf("validate %s runtime token: %w", providerName, err)
	}
	runtimeBootstrapper = nil

	manager, err := firewall.PrepareDetectedLinuxFirewall(ctx)
	if err != nil {
		return fmt.Errorf("prepare Linux firewall: %w", err)
	}

	if err := credentials.WriteRepositoryRuntimeToken(
		providerName,
		string(runtimeSecret),
	); err != nil {
		return fmt.Errorf("save %s runtime credential: %w", providerName, err)
	}
	clearInstallSecret(runtimeSecret)

	configRepository := *repositoryValue
	if providerName == config.RepositoryProviderGitHub {
		configRepository = "https://github.com/" + configRepository
	}

	if err := writeAutomatedInstallConfig(
		*configPath,
		providerName,
		configRepository,
		*branch,
		serverID,
		string(manager),
		*firewallMode,
		ports,
	); err != nil {
		return fmt.Errorf("write installation configuration: %w", err)
	}

	if err := deployment.Install(); err != nil {
		return fmt.Errorf(
			"deploy GitGate services: %w; after resolving the cause, retry with: gitgate install --resume",
			err,
		)
	}

	fmt.Println("GitGate installation completed.")
	fmt.Printf("Configuration: %s\n", *configPath)
	fmt.Printf("Repository provider: %s\n", providerName)
	fmt.Printf("Server name: %s\n", name)
	fmt.Printf("Server ID: %s\n", serverID)
	fmt.Printf("Control repository: %s\n", *repositoryValue)
	fmt.Printf("Branch: %s\n", *branch)
	fmt.Printf("Firewall backend: %s\n", manager)
	fmt.Printf("Firewall mode: %s\n", *firewallMode)
	fmt.Printf("Permanent allowed ports: %d\n", len(ports))
	fmt.Printf("Binary: %s\n", deployment.BinaryPath)
	fmt.Println("Main service: gitgate.service")
	fmt.Println("Health service: gitgate-health.service")
	fmt.Println("Both GitGate services have been enabled and started.")
	fmt.Println("The bootstrap token was not saved.")

	return nil
}

func validateInstallRepository(value string) error {
	if strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, " \t\r\n") {
		return errors.New("--repository must use owner/repository format without whitespace")
	}

	parts := strings.Split(value, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("--repository must use owner/repository format")
	}

	return nil
}

func parseInstallPermanentPorts(value string) ([]config.PermanentAllowedPort, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}

	seen := make(map[config.PermanentAllowedPort]struct{})
	var result []config.PermanentAllowedPort

	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		parts := strings.Split(item, "/")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid permanent port %q: expected port/protocol, for example 22/tcp", item)
		}

		portValue, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil || portValue == 0 {
			return nil, fmt.Errorf("invalid permanent port number in %q", item)
		}

		protocol := strings.ToLower(parts[1])
		if protocol != "tcp" && protocol != "udp" {
			return nil, fmt.Errorf("invalid protocol in %q: expected tcp or udp", item)
		}

		entry := config.PermanentAllowedPort{
			Protocol: domain.Protocol(protocol),
			Port:     uint16(portValue),
		}
		if _, exists := seen[entry]; exists {
			return nil, fmt.Errorf("duplicate permanent port %s/%d", protocol, portValue)
		}

		seen[entry] = struct{}{}
		result = append(result, entry)
	}

	return result, nil
}

func readInstallSecretFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf(
			"%q has permissions %04o; expected no group or other permissions (0600)",
			path,
			info.Mode().Perm(),
		)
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
	for _, b := range data {
		if b == 0 {
			clearInstallSecret(data)
			return nil, errors.New("token file contains a NUL byte")
		}
	}

	return data, nil
}

func clearInstallSecret(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func writeAutomatedInstallConfig(
	path string,
	provider string,
	repositoryURL string,
	branch string,
	serverID string,
	backend string,
	mode string,
	ports []config.PermanentAllowedPort,
) error {
	if err := ensureInstallConfigDoesNotExist(path); err != nil {
		return err
	}

	if err := validateRepositoryProvider(provider); err != nil {
		return err
	}

	switch backend {
	case config.LinuxFirewallBackendNFTables,
		config.LinuxFirewallBackendIPTables,
		config.LinuxFirewallBackendIPTablesNFT:
	default:
		return fmt.Errorf("unsupported Linux firewall backend %q", backend)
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
	cfg.Firewall.Backend = backend
	cfg.State.Path = "/var/lib/gitgate/state.jsonl"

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
		return fmt.Errorf("encode configuration YAML: %w", err)
	}

	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}

	tempFile, err := os.CreateTemp(directory, ".gitgate-config-*")
	if err != nil {
		return fmt.Errorf("create temporary configuration: %w", err)
	}

	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if err := tempFile.Chmod(0600); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set configuration permissions: %w", err)
	}
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write configuration: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync configuration: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close configuration: %w", err)
	}
	if err := os.Link(tempPath, path); err != nil {
		return fmt.Errorf("install configuration without overwriting: %w", err)
	}

	return nil
}

func ensureInstallConfigDoesNotExist(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("configuration path is required")
	}

	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("configuration file %q already exists; refusing to overwrite it", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect configuration path: %w", err)
	}
	return nil
}
