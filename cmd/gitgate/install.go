package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/credentials"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/github"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type installConfiguration struct {
	Server struct {
		ID string `yaml:"id"`
	} `yaml:"server"`

	GitHub struct {
		Repository   string `yaml:"repository"`
		Branch       string `yaml:"branch"`
		PollInterval string `yaml:"poll_interval"`
	} `yaml:"github"`

	Access struct {
		GlobalMaxTTL string `yaml:"global_max_ttl"`
	} `yaml:"access"`

	Firewall struct {
		Mode    string `yaml:"mode"`
		Backend string `yaml:"backend"`
	} `yaml:"firewall"`

	State struct {
		Path string `yaml:"path"`
	} `yaml:"state"`
}

func runInstall(args []string) error {
	if runtime.GOOS != "linux" {
		return firewall.ErrUnsupportedLinuxFirewallInstallation
	}

	flags := flag.NewFlagSet("gitgate install", flag.ContinueOnError)
	configPath := flags.String(
		"config",
		"gitgate.yaml",
		"path to GitGate YAML configuration",
	)

	if err := flags.Parse(args); err != nil {
		return err
	}

	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected install arguments: %v", flags.Args())
	}

	if _, err := os.Stat(*configPath); err == nil {
		return fmt.Errorf(
			"configuration file %q already exists; refusing to overwrite it",
			*configPath,
		)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect configuration path: %w", err)
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
	)
	defer stop()

	reader := bufio.NewReader(os.Stdin)

	fmt.Println("GitGate initial installation")
	fmt.Println("-----------------------------")
	fmt.Println()

	repository, err := readInstallValue(
		reader,
		os.Stdout,
		"GitHub control repository (owner/repository): ",
		"",
	)
	if err != nil {
		return err
	}

	if repository == "" {
		return errors.New("GitHub control repository is required")
	}

	branch, err := readInstallValue(
		reader,
		os.Stdout,
		"GitHub branch",
		"main",
	)
	if err != nil {
		return err
	}

	if branch == "" {
		branch = "main"
	}

	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("get server hostname: %w", err)
	}

	serverName := strings.TrimSpace(hostname)
	if serverName == "" {
		return errors.New("server hostname is empty")
	}

	fmt.Printf("Server name: %s\n", serverName)
	fmt.Println()

	fmt.Println("Two separate GitHub tokens are required.")
	fmt.Println("Bootstrap token: Contents read/write, used only during installation.")
	fmt.Println("Runtime token: Contents read-only, used by the GitGate service.")
	fmt.Println()

	fmt.Print("GitHub bootstrap token (input hidden): ")
	bootstrapToken, err := readInstallToken()
	if err != nil {
		return fmt.Errorf("read bootstrap token: %w", err)
	}

	fmt.Print("GitHub runtime read-only token (input hidden): ")
	runtimeToken, err := readInstallToken()
	if err != nil {
		bootstrapToken = ""
		return fmt.Errorf("read runtime token: %w", err)
	}

	if bootstrapToken == runtimeToken {
		bootstrapToken = ""
		runtimeToken = ""
		return errors.New(
			"bootstrap and runtime tokens must be different",
		)
	}

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	bootstrapClient, err := github.NewHTTPClientForBranch(
		repository,
		branch,
		bootstrapToken,
		httpClient,
	)
	if err != nil {
		bootstrapToken = ""
		runtimeToken = ""
		return fmt.Errorf("initialize GitHub bootstrap client: %w", err)
	}

	runtimeClient, err := github.NewHTTPClientForBranch(
		repository,
		branch,
		runtimeToken,
		httpClient,
	)
	if err != nil {
		bootstrapToken = ""
		runtimeToken = ""
		return fmt.Errorf("initialize GitHub runtime client: %w", err)
	}

	fmt.Println()
	fmt.Println("Checking GitHub bootstrap token permissions...")

	if err := bootstrapClient.ValidateRepositoryWriteAccess(ctx); err != nil {
		bootstrapToken = ""
		runtimeToken = ""
		return fmt.Errorf(
			"GitHub bootstrap token validation failed: %w",
			err,
		)
	}

	fmt.Println("GitHub bootstrap write access verified.")

	fmt.Println()
	fmt.Println("Checking for an existing server registration...")

	serverID, registered, err := bootstrapClient.FindRegisteredServerID(
		ctx,
		serverName,
	)
	if err != nil {
		bootstrapToken = ""
		runtimeToken = ""
		return fmt.Errorf("check existing server registration: %w", err)
	}

	if registered {
		fmt.Println("Existing server registration found. Reusing its server ID.")
	} else {
		serverID, err = generateInstallUUID()
		if err != nil {
			bootstrapToken = ""
			runtimeToken = ""
			return fmt.Errorf("generate server UUID: %w", err)
		}

		fmt.Println("No existing registration found. Generated a new server ID.")
	}

	fmt.Printf("Server ID: %s\n", serverID)

	fmt.Println()
	fmt.Println("Initializing GitHub control repository...")

	if err := bootstrapClient.BootstrapControlRepository(
		ctx,
		serverName,
		serverID,
	); err != nil {
		bootstrapToken = ""
		runtimeToken = ""
		return fmt.Errorf("initialize GitHub control repository: %w", err)
	}

	fmt.Println("GitHub control repository initialized.")

	// The bootstrap token is no longer needed and is never persisted.
	bootstrapToken = ""
	bootstrapClient = nil

	fmt.Println()
	fmt.Println("Checking GitHub runtime token repository read access...")

	if err := runtimeClient.ValidateRepositoryReadAccess(ctx); err != nil {
		runtimeToken = ""
		return fmt.Errorf(
			"GitHub runtime token validation failed: %w",
			err,
		)
	}

	fmt.Println("GitHub runtime repository read access verified.")
	fmt.Println("Ensure the runtime token has Contents: Read and no write permissions.")

	fmt.Println()
	fmt.Println("Saving GitHub runtime credential...")

	if err := credentials.WriteGitHubRuntimeToken(runtimeToken); err != nil {
		runtimeToken = ""
		return fmt.Errorf("save GitHub runtime credential: %w", err)
	}

	runtimeToken = ""

	fmt.Println("GitHub runtime credential saved.")

	fmt.Println()
	fmt.Println("Detecting and preparing Linux firewall...")

	manager, err := firewall.PrepareDetectedLinuxFirewall(ctx)
	if err != nil {
		return fmt.Errorf("prepare Linux firewall: %w", err)
	}

	fmt.Printf("Detected Linux firewall backend: %s\n", manager)

	if err := writeInitialInstallConfig(
		*configPath,
		repository,
		branch,
		serverID,
		string(manager),
	); err != nil {
		return fmt.Errorf(
			"firewall %q was prepared, but configuration could not be saved: %w",
			manager,
			err,
		)
	}

	fmt.Println()
	fmt.Println("GitGate installation completed.")
	fmt.Printf("Configuration: %s\n", *configPath)
	fmt.Printf("Server name: %s\n", serverName)
	fmt.Printf("Server ID: %s\n", serverID)
	fmt.Printf("Control repository: %s\n", repository)
	fmt.Printf("Branch: %s\n", branch)
	fmt.Printf("Firewall backend: %s\n", manager)
	fmt.Println()
	fmt.Println("You can now start GitGate.")

	return nil
}

func readInstallValue(
	reader *bufio.Reader,
	writer io.Writer,
	prompt string,
	defaultValue string,
) (string, error) {
	if defaultValue != "" {
		_, _ = fmt.Fprintf(writer, "%s [%s]: ", prompt, defaultValue)
	} else {
		_, _ = fmt.Fprint(writer, prompt)
	}

	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read installation input: %w", err)
	}

	value = strings.TrimSpace(value)

	if value == "" {
		return defaultValue, nil
	}

	return value, nil
}

func readInstallToken() (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New(
			"GitHub token input requires an interactive terminal",
		)
	}

	tokenBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()

	if err != nil {
		return "", fmt.Errorf("read GitHub token: %w", err)
	}

	token := string(bytes.TrimSpace(tokenBytes))

	for i := range tokenBytes {
		tokenBytes[i] = 0
	}

	if token == "" {
		return "", errors.New("GitHub Personal Access Token is required")
	}

	return token, nil
}

func generateInstallUUID() (string, error) {
	var value [16]byte

	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}

	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80

	encoded := hex.EncodeToString(value[:])

	return fmt.Sprintf(
		"%s-%s-%s-%s-%s",
		encoded[0:8],
		encoded[8:12],
		encoded[12:16],
		encoded[16:20],
		encoded[20:32],
	), nil
}

func writeInitialInstallConfig(
	path string,
	repository string,
	branch string,
	serverID string,
	backend string,
) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("configuration path is required")
	}

	if strings.TrimSpace(repository) == "" {
		return errors.New("GitHub repository is required")
	}

	if strings.TrimSpace(branch) == "" {
		return errors.New("GitHub branch is required")
	}

	if strings.TrimSpace(serverID) == "" {
		return errors.New("server ID is required")
	}

	switch backend {
	case "nftables", "iptables", "iptables-nft":
	default:
		return fmt.Errorf("unsupported Linux firewall backend %q", backend)
	}

	var config installConfiguration

	config.Server.ID = serverID
	config.GitHub.Repository = repository
	config.GitHub.Branch = branch
	config.GitHub.PollInterval = "30s"
	config.Access.GlobalMaxTTL = "24h"
	config.Firewall.Mode = string(domain.FirewallModePreserve)
	config.Firewall.Backend = backend
	config.State.Path = "/var/lib/gitgate/state.jsonl"

	data, err := yaml.Marshal(&config)
	if err != nil {
		return fmt.Errorf("encode configuration: %w", err)
	}

	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf(
			"configuration file %q already exists; refusing to overwrite it",
			path,
		)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect configuration path: %w", err)
	}

	directory := filepath.Dir(path)

	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}

	tempFile, err := os.CreateTemp(
		directory,
		".gitgate-config-*",
	)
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

// updateLinuxFirewallBackend changes only firewall.backend in the YAML file.
// Other configuration values and comments are retained by editing the YAML
// node tree rather than decoding and re-encoding the complete configuration.
func updateLinuxFirewallBackend(
	path string,
	backend string,
) error {
	switch backend {
	case "nftables", "iptables", "iptables-nft":
	default:
		return fmt.Errorf("unsupported Linux firewall backend %q", backend)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}

	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))

	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("decode configuration YAML: %w", err)
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return fmt.Errorf("decode trailing YAML content: %w", err)
		}

		return errors.New("configuration must contain exactly one YAML document")
	}

	if document.Kind != yaml.DocumentNode ||
		len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration root must be a YAML mapping")
	}

	root := document.Content[0]

	firewallNode := mappingValue(root, "firewall")
	if firewallNode == nil {
		firewallNode = &yaml.Node{
			Kind: yaml.MappingNode,
			Tag:  "!!map",
		}

		root.Content = append(
			root.Content,
			&yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: "firewall",
			},
			firewallNode,
		)
	}

	if firewallNode.Kind != yaml.MappingNode {
		return errors.New("configuration field firewall must be a YAML mapping")
	}

	backendNode := mappingValue(firewallNode, "backend")
	if backendNode == nil {
		firewallNode.Content = append(
			firewallNode.Content,
			&yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: "backend",
			},
			&yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: backend,
			},
		)
	} else {
		backendNode.Kind = yaml.ScalarNode
		backendNode.Tag = "!!str"
		backendNode.Value = backend
		backendNode.Content = nil
	}

	updated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode updated configuration: %w", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect configuration file: %w", err)
	}

	if err := os.WriteFile(path, updated, info.Mode().Perm()); err != nil {
		return fmt.Errorf("write updated configuration: %w", err)
	}

	return nil
}

func mappingValue(
	mapping *yaml.Node,
	key string,
) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}

	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}

	return nil
}