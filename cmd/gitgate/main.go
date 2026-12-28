package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/anderssupertec/GitGate/internal/app"
	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/health"
	"github.com/anderssupertec/GitGate/internal/state"
)

type firewallCloser interface {
	Close() error
}

type firewallValidator interface {
	Validate(context.Context) error
}

func main() {
	if err := run(); err != nil {
		log.Printf("GitGate stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "install":
			return runInstallCommand(os.Args[2:])
		case "service":
			return runServiceCommand(os.Args[2:], false)
		case "health-service":
			return runServiceCommand(os.Args[2:], true)
		}
	}

	flags := flag.NewFlagSet("gitgate", flag.ContinueOnError)
	flags.SetOutput(os.Stdout)

	configPath := flags.String(
		"config",
		"gitgate.yaml",
		"path to GitGate YAML configuration",
	)

	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), `GitGate - repository-driven firewall access manager

Usage:
  gitgate [options]
  gitgate install [options]
  gitgate service [options]
  gitgate health-service [options]

Commands:
  install          Prepare a GitGate installation
  service          Run the main GitGate service
  health-service   Run the independent GitGateHealth service

Options:`)
		flags.PrintDefaults()
		fmt.Fprintln(flags.Output(), `
Examples:
  gitgate --config /etc/gitgate/gitgate.yaml
  gitgate install --help
  gitgate service --config /etc/gitgate/gitgate.yaml
  gitgate health-service --config /etc/gitgate/gitgate.yaml`)
	}

	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}

	return runService(*configPath)
}

func runServiceCommand(args []string, healthService bool) error {
	name := "GitGate"
	command := "service"

	if healthService {
		name = "GitGateHealth"
		command = "health-service"
	}

	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(os.Stdout)

	configPath := flags.String(
		"config",
		"gitgate.yaml",
		"path to GitGate YAML configuration",
	)

	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), `Usage:
  gitgate %s [options]

Options:
`, command)
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}

	absoluteConfigPath, err := filepath.Abs(*configPath)
	if err != nil {
		return fmt.Errorf("resolve configuration path: %w", err)
	}

	runner := func(ctx context.Context) error {
		if healthService {
			switch runtime.GOOS {
			case "windows":
				return runWindowsHealthService(ctx, absoluteConfigPath)
			case "linux":
				return runLinuxHealthService(ctx, absoluteConfigPath)
			default:
				return fmt.Errorf(
					"%s is not supported on %s",
					command,
					runtime.GOOS,
				)
			}
		}

		return runServiceContext(ctx, absoluteConfigPath)
	}

	switch runtime.GOOS {
	case "windows":
		return runWindowsService(name, runner)
	case "linux":
		return runLinuxService(name, runner)
	default:
		return fmt.Errorf(
			"GitGate services are not supported on %s",
			runtime.GOOS,
		)
	}
}

func runService(configPath string) error {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
	)
	defer stop()

	return runServiceContext(ctx, configPath)
}

func runServiceContext(ctx context.Context, configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	log.Printf(
		"Starting GitGate: provider=%s repository=%s branch=%s server_id=%s global_max_ttl=%s",
		cfg.EffectiveRepositoryProvider(),
		cfg.EffectiveRepositoryURL(),
		cfg.Branch,
		cfg.ServerID,
		cfg.GlobalMaxTTL,
	)

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	repositoryReader, err := newRepositoryReader(cfg, httpClient)
	if err != nil {
		return err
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

	if cfg.FirewallMode == domain.FirewallModeSecure {
		switch runtime.GOOS {
		case "linux":
			manager, err := configuredLinuxFirewallManager(cfg)
			if err != nil {
				return err
			}

			ports := make(
				[]firewall.LinuxPermanentAllowedPort,
				0,
				len(cfg.PermanentAllowedPorts),
			)

			for _, entry := range cfg.PermanentAllowedPorts {
				ports = append(ports, firewall.LinuxPermanentAllowedPort{
					Protocol: entry.Protocol,
					Port:     entry.Port,
				})
			}

			log.Printf(
				"WARNING: Secure Mode will apply a default-deny inbound firewall policy using backend %q. Existing firewall permissions may be changed. Ensure SSH or other required management ports are included in permanent_allowed_ports.",
				manager,
			)

			if err := firewall.ApplyLinuxSecureFirewall(
				ctx,
				manager,
				ports,
			); err != nil {
				return fmt.Errorf("apply Linux Secure Mode firewall policy: %w", err)
			}

			log.Printf(
				"Linux Secure Mode firewall policy applied: backend=%s permanent_allowed_ports=%d",
				manager,
				len(ports),
			)

		case "windows":
			ports := make(
				[]firewall.WindowsPermanentAllowedPort,
				0,
				len(cfg.PermanentAllowedPorts),
			)

			for _, entry := range cfg.PermanentAllowedPorts {
				ports = append(ports, firewall.WindowsPermanentAllowedPort{
					Protocol: entry.Protocol,
					Port:     entry.Port,
				})
			}

			log.Printf(
				"WARNING: Windows Secure Mode will apply a default-deny inbound firewall policy. Ensure required management ports are included in permanent_allowed_ports.",
			)

			if err := firewall.ApplyWindowsSecureFirewall(
				ctx,
				ports,
			); err != nil {
				return fmt.Errorf("apply Windows Secure Mode firewall policy: %w", err)
			}

			log.Printf(
				"Windows Secure Mode firewall policy applied: permanent_allowed_ports=%d",
				len(ports),
			)

		default:
			return fmt.Errorf(
				"firewall mode %q is not supported on %s",
				cfg.FirewallMode,
				runtime.GOOS,
			)
		}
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
		Client:       repositoryReader,
		Store:        store,
		Firewall:     fw,
		ServerID:     cfg.ServerID,
		GlobalMaxTTL: cfg.GlobalMaxTTL,
	}

	heartbeatPath := cfg.EffectiveHeartbeatPath()

	if cfg.HealthReaderGID != nil {
		if err := health.PrepareHeartbeatDirectoryForReaderGroup(
			filepath.Dir(heartbeatPath),
			*cfg.HealthReaderGID,
		); err != nil {
			return fmt.Errorf(
				"prepare health heartbeat directory for reader group: %w",
				err,
			)
		}

		log.Printf(
			"Health heartbeat reader group enabled: gid=%d directory=%s",
			*cfg.HealthReaderGID,
			filepath.Dir(heartbeatPath),
		)
	}

	log.Printf(
		"GitGate started: poll_interval=%s state=%s heartbeat=%s",
		cfg.PollInterval,
		cfg.StatePath,
		heartbeatPath,
	)

	if err := poller.RunWithSuccess(
		ctx,
		cfg.PollInterval,
		func(err error) {
			log.Printf("Polling error: %v", err)
		},
		func(completedAt time.Time) error {
			if cfg.HealthReaderGID != nil {
				if err := health.WriteProcessHeartbeatAtWithReaderGroup(
					heartbeatPath,
					completedAt,
					os.Getpid(),
					*cfg.HealthReaderGID,
				); err != nil {
					return fmt.Errorf("write health heartbeat: %w", err)
				}

				return nil
			}

			if err := health.WriteProcessHeartbeatAt(
				heartbeatPath,
				completedAt,
				os.Getpid(),
			); err != nil {
				return fmt.Errorf("write health heartbeat: %w", err)
			}

			return nil
		},
	); err != nil {
		return fmt.Errorf("run polling loop: %w", err)
	}

	log.Printf("GitGate stopped")

	return nil
}

func configuredLinuxFirewallManager(
	cfg config.Config,
) (firewall.LinuxFirewallManager, error) {
	switch cfg.LinuxFirewallBackend {
	case config.LinuxFirewallBackendNFTables:
		return firewall.LinuxFirewallNFTables, nil

	case config.LinuxFirewallBackendIPTables:
		return firewall.LinuxFirewallIPTables, nil

	case config.LinuxFirewallBackendIPTablesNFT:
		return firewall.LinuxFirewallIPTablesNFT, nil

	default:
		return "", fmt.Errorf(
			"unsupported configured Linux firewall backend %q",
			cfg.LinuxFirewallBackend,
		)
	}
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
		manager, err := configuredLinuxFirewallManager(cfg)
		if err != nil {
			if cfg.LinuxFirewallBackend == "" {
				return nil, fmt.Errorf(
					"firewall.backend must be configured on Linux; "+
						"expected one of %q, %q or %q",
					config.LinuxFirewallBackendNFTables,
					config.LinuxFirewallBackendIPTables,
					config.LinuxFirewallBackendIPTablesNFT,
				)
			}

			return nil, err
		}

		var fw firewall.Firewall

		switch manager {
		case firewall.LinuxFirewallNFTables,
			firewall.LinuxFirewallIPTablesNFT:

			nftables, err := firewall.NewNFTablesFirewall()
			if err != nil {
				return nil, err
			}

			fw = nftables

		case firewall.LinuxFirewallIPTables:
			iptables, err := firewall.NewIPTablesFirewall(manager)
			if err != nil {
				return nil, err
			}

			fw = iptables

		default:
			return nil, fmt.Errorf(
				"unsupported Linux firewall backend %q",
				manager,
			)
		}

		validator, ok := fw.(firewallValidator)
		if !ok {
			return nil, fmt.Errorf(
				"configured Linux firewall backend %q does not support validation",
				manager,
			)
		}

		if err := validator.Validate(context.Background()); err != nil {
			return nil, fmt.Errorf(
				"validate configured Linux firewall backend %q: %w",
				manager,
				err,
			)
		}

		log.Printf("Using configured Linux firewall backend %q", manager)

		return fw, nil

	default:
		return nil, fmt.Errorf(
			"unsupported operating system %q: GitGate firewall backend is available only on Windows and Linux",
			runtime.GOOS,
		)
	}
}
