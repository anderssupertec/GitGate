// cmd/gitgate/install_command.go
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
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/github"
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

func runInstallCommand(args []string) error {
	flags := flag.NewFlagSet("gitgate install", flag.ContinueOnError)
	flags.SetOutput(os.Stdout)

	configPath := flags.String("config", "gitgate.yaml", "configuration file path")
	provider := flags.String("provider", "github", "repository provider (automated bootstrap currently supports github)")
	repository := flags.String("repository", "", "GitHub control repository in owner/repository format")
	branch := flags.String("branch", "main", "control repository branch")
	serverName := flags.String("server-name", "", "server registration name (default: system hostname)")
	firewallMode := flags.String("firewall-mode", "", "firewall mode: preserve or secure (required for automated installation)")
	permanentPorts := flags.String("permanent-allowed-ports", "", "permanent inbound ports, comma-separated (for example: 22/tcp,443/tcp)")
	bootstrapToken := flags.String("bootstrap-token-file", "", "file containing the temporary GitHub Contents read/write token")
	runtimeToken := flags.String("runtime-token-file", "", "file containing the GitHub runtime Contents read-only token")

	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), `Usage:
  gitgate install [options]

Interactive installation:
  gitgate install

Non-interactive installation (Ansible):
  gitgate install --provider github --repository owner/repository \
    --branch main --firewall-mode secure \
    --bootstrap-token-file /run/secrets/gitgate-bootstrap \
    --runtime-token-file /run/secrets/gitgate-runtime

Options:`)
		flags.PrintDefaults()
		fmt.Fprintln(flags.Output(), `
Notes:
  --firewall-mode is mandatory for non-interactive installation.
  The bootstrap token must have repository Contents read/write access.
  The runtime token must have repository Contents read access only.
  Tokens are read from files and are never accepted as command-line values.
  Token files on Linux must not grant group or other permissions.
  Automated bootstrap currently supports GitHub only.
  Secure Mode applies its default-deny policy when the service starts.
  Existing firewall permissions may change. Include management ports, such
  as SSH, in --permanent-allowed-ports when they must remain accessible.

Examples:
  gitgate install
  gitgate install --config /etc/gitgate/gitgate.yaml --provider github \
    --repository organization/gitgate-control --branch main \
    --firewall-mode preserve \
    --bootstrap-token-file /run/secrets/bootstrap-token \
    --runtime-token-file /run/secrets/runtime-token
  gitgate install --config /etc/gitgate/gitgate.yaml --provider github \
    --repository organization/gitgate-control --firewall-mode secure \
    --permanent-allowed-ports 22/tcp,443/tcp \
    --bootstrap-token-file /run/secrets/bootstrap-token \
    --runtime-token-file /run/secrets/runtime-token`)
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

	automated := *repository != "" ||
		*serverName != "" ||
		*firewallMode != "" ||
		*permanentPorts != "" ||
		*bootstrapToken != "" ||
		*runtimeToken != "" ||
		*provider != config.RepositoryProviderGitHub ||
		*branch != "main"

	if !automated {
		return runInstall(args)
	}

	if runtime.GOOS != "linux" {
		return firewall.ErrUnsupportedLinuxFirewallInstallation
	}

	if *provider != config.RepositoryProviderGitHub {
		return fmt.Errorf(
			"automated bootstrap for provider %q is not supported yet; currently supported: github",
			*provider,
		)
	}

	if *repository == "" {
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

	if err := validateInstallRepository(*repository); err != nil {
		return err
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

	bootstrapClient, err := github.NewHTTPClientForBranch(
		*repository,
		*branch,
		string(bootstrapSecret),
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize GitHub bootstrap client: %w", err)
	}

	runtimeClient, err := github.NewHTTPClientForBranch(
		*repository,
		*branch,
		string(runtimeSecret),
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize GitHub runtime client: %w", err)
	}

	if err := bootstrapClient.ValidateRepositoryWriteAccess(ctx); err != nil {
		return fmt.Errorf("validate GitHub bootstrap token: %w", err)
	}

	serverID, registered, err := bootstrapClient.FindRegisteredServerID(ctx, name)
	if err != nil {
		return fmt.Errorf("find existing server registration: %w", err)
	}
	if !registered {
		serverID, err = generateInstallUUID()
		if err != nil {
			return fmt.Errorf("generate server ID: %w", err)
		}
	}

	if err := bootstrapClient.BootstrapControlRepository(ctx, name, serverID); err != nil {
		return fmt.Errorf("bootstrap GitHub control repository: %w", err)
	}

	clearInstallSecret(bootstrapSecret)
	bootstrapClient = nil

	if err := runtimeClient.ValidateRepositoryReadAccess(ctx); err != nil {
		return fmt.Errorf("validate GitHub runtime token: %w", err)
	}
	runtimeClient = nil

	manager, err := firewall.PrepareDetectedLinuxFirewall(ctx)
	if err != nil {
		return fmt.Errorf("prepare Linux firewall: %w", err)
	}

	if err := credentials.WriteGitHubRuntimeToken(string(runtimeSecret)); err != nil {
		return fmt.Errorf("save GitHub runtime credential: %w", err)
	}
	clearInstallSecret(runtimeSecret)

	if err := writeAutomatedInstallConfig(
		*configPath,
		*repository,
		*branch,
		serverID,
		string(manager),
		*firewallMode,
		ports,
	); err != nil {
		return fmt.Errorf("write installation configuration: %w", err)
	}

	fmt.Println("GitGate installation completed.")
	fmt.Printf("Configuration: %s\n", *configPath)
	fmt.Printf("Server name: %s\n", name)
	fmt.Printf("Server ID: %s\n", serverID)
	fmt.Printf("Control repository: %s\n", *repository)
	fmt.Printf("Branch: %s\n", *branch)
	fmt.Printf("Firewall backend: %s\n", manager)
	fmt.Printf("Firewall mode: %s\n", *firewallMode)
	fmt.Printf("Permanent allowed ports: %d\n", len(ports))
	fmt.Println("The bootstrap token was not saved.")
	fmt.Println("Start GitGate to activate the configured firewall mode.")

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
	repository string,
	branch string,
	serverID string,
	backend string,
	mode string,
	ports []config.PermanentAllowedPort,
) error {
	if err := ensureInstallConfigDoesNotExist(path); err != nil {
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
	cfg.Repository.Provider = config.RepositoryProviderGitHub
	cfg.Repository.URL = "https://github.com/" + repository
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
