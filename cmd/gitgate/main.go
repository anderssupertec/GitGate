package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/anderssupertec/GitGate/internal/app"
	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/github"
	"github.com/anderssupertec/GitGate/internal/state"
)

type firewallCloser interface {
	Close() error
}

func main() {
	if err := run(); err != nil {
		log.Printf("GitGate stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String(
		"config",
		"gitgate.yaml",
		"path to GitGate YAML configuration",
	)
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	if cfg.FirewallMode != domain.FirewallModePreserve {
		return fmt.Errorf(
			"firewall mode %q is not implemented; only preserve mode is currently supported",
			cfg.FirewallMode,
		)
	}

	log.Printf(
		"Starting GitGate: repository=%s branch=%s server_id=%s global_max_ttl=%s",
		cfg.ControlRepo,
		cfg.Branch,
		cfg.ServerID,
		cfg.GlobalMaxTTL,
	)

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	githubClient, err := github.NewHTTPClientFromCredentialForBranch(
		cfg.ControlRepo,
		cfg.Branch,
		httpClient,
	)
	if err != nil {
		return fmt.Errorf("initialize GitHub client: %w", err)
	}

	fw, err := newFirewallBackend(cfg)
	if err != nil {
		return fmt.Errorf("initialize firewall backend: %w", err)
	}

	if closer, ok := fw.(firewallCloser); ok {
		defer func() {
			if err := closer.Close(); err != nil {
				log.Printf("Close firewall backend: %v", err)
			}
		}()
	}

	store, err := state.OpenJSONStore(cfg.StatePath)
	if err != nil {
		return fmt.Errorf("open state ledger: %w", err)
	}

	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("Close state ledger: %v", err)
		}
	}()

	poller := &app.Poller{
		Client:       githubClient,
		Store:        store,
		Firewall:     fw,
		ServerID:     cfg.ServerID,
		GlobalMaxTTL: cfg.GlobalMaxTTL,
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
	)
	defer stop()

	log.Printf(
		"GitGate started: poll_interval=%s state=%s",
		cfg.PollInterval,
		cfg.StatePath,
	)

	if err := poller.Run(
		ctx,
		cfg.PollInterval,
		func(err error) {
			log.Printf("Polling error: %v", err)
		},
	); err != nil {
		return fmt.Errorf("run polling loop: %w", err)
	}

	log.Printf("GitGate stopped")

	return nil
}

func newFirewallBackend(
	cfg config.Config,
) (firewall.Firewall, error) {
	switch runtime.GOOS {
	case "windows":
		fw, err := firewall.NewWindowsFirewall()
		if err != nil {
			return nil, err
		}

		log.Printf("Using Windows Defender Firewall backend")

		return fw, nil

	case "linux":
		detection, err := firewall.DetectLinuxFirewall(
			context.Background(),
		)
		if err != nil {
			return nil, fmt.Errorf(
				"detect Linux firewall: %w",
				err,
			)
		}

		if err := firewall.ValidateLinuxUFWBackend(detection); err != nil {
			return nil, fmt.Errorf(
				"validate Linux firewall: %w",
				err,
			)
		}

		ownershipPath := cfg.StatePath + ".ufw-ownership.jsonl"

		fw, err := firewall.NewUFWManagedFirewall(ownershipPath)
		if err != nil {
			return nil, err
		}

		log.Printf(
			"Using managed UFW backend: ownership_registry=%s",
			ownershipPath,
		)

		return fw, nil

	default:
		return nil, fmt.Errorf(
			"unsupported operating system %q: GitGate firewall backend is available only on Windows and Linux",
			runtime.GOOS,
		)
	}
}
