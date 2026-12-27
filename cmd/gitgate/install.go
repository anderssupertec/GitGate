package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"gopkg.in/yaml.v3"
)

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

	// Require a complete, valid configuration before changing the firewall.
	if _, err := config.Load(*configPath); err != nil {
		return fmt.Errorf("validate configuration before installation: %w", err)
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
	)
	defer stop()

	log.Printf("Detecting and preparing Linux firewall")

	manager, err := firewall.PrepareDetectedLinuxFirewall(ctx)
	if err != nil {
		return fmt.Errorf("prepare Linux firewall: %w", err)
	}

	if err := updateLinuxFirewallBackend(
		*configPath,
		string(manager),
	); err != nil {
		return fmt.Errorf(
			"firewall %q was prepared, but configuration could not be updated: %w",
			manager,
			err,
		)
	}

	log.Printf("Detected Linux firewall backend: %s", manager)
	log.Printf("GitGate firewall infrastructure prepared")
	log.Printf("Configuration updated: %s", *configPath)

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
	case config.LinuxFirewallBackendNFTables,
		config.LinuxFirewallBackendIPTables,
		config.LinuxFirewallBackendIPTablesNFT:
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

		return fmt.Errorf("configuration must contain exactly one YAML document")
	}

	if document.Kind != yaml.DocumentNode ||
		len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("configuration root must be a YAML mapping")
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
		return fmt.Errorf("configuration field firewall must be a YAML mapping")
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
