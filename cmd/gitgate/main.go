package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/app"
	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/github"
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
	if len(os.Args) > 1 && os.Args[1] == "install" {
		return runInstall(os.Args[2:])
	}

	flags := flag.NewFlagSet("gitgate", flag.ContinueOnError)
	configPath := flags.String(
		"config",
		"gitgate.yaml",
		"path to GitGate YAML configuration",
	)

	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}

	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}

	return runService(*configPath)
}

func runService(configPath string) error {
	cfg, err := config.Load(configPath)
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

	heartbeatPath := cfg.EffectiveHeartbeatPath()

	if cfg.HealthReaderSID != "" {
		if runtime.GOOS != "windows" {
			return fmt.Errorf(
				"health.reader_sid is supported only on Windows",
			)
		}

		stateDirectory, err := filepath.Abs(filepath.Dir(cfg.StatePath))
		if err != nil {
			return fmt.Errorf(
				"resolve state ledger directory: %w",
				err,
			)
		}

		stateDirectory = filepath.Clean(stateDirectory)

		if cfg.HealthHeartbeatPath == "" {
			heartbeatDirectory, err := filepath.Abs(
				cfg.StatePath + ".health",
			)
			if err != nil {
				return fmt.Errorf(
					"resolve dedicated health heartbeat directory: %w",
					err,
				)
			}

			heartbeatDirectory = filepath.Clean(heartbeatDirectory)
			heartbeatPath = filepath.Join(
				heartbeatDirectory,
				"heartbeat.json",
			)
		} else {
			heartbeatPath, err = filepath.Abs(heartbeatPath)
			if err != nil {
				return fmt.Errorf(
					"resolve configured health heartbeat path: %w",
					err,
				)
			}

			heartbeatPath = filepath.Clean(heartbeatPath)
		}

		heartbeatDirectory := filepath.Dir(heartbeatPath)

		if err := validateHeartbeatDirectoryIsolation(
			stateDirectory,
			heartbeatDirectory,
		); err != nil {
			return fmt.Errorf(
				"invalid health heartbeat directory: %w",
				err,
			)
		}

		if err := health.PrepareHeartbeatDirectoryForReaderSID(
			heartbeatDirectory,
			heartbeatPath,
			cfg.HealthReaderSID,
		); err != nil {
			return fmt.Errorf(
				"prepare health heartbeat directory for reader SID: %w",
				err,
			)
		}

		log.Printf(
			"Health heartbeat reader SID enabled: sid=%s directory=%s",
			cfg.HealthReaderSID,
			heartbeatDirectory,
		)
	}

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

			if cfg.HealthReaderSID != "" {
				if err := health.WriteProcessHeartbeatAtWithReaderSID(
					heartbeatPath,
					completedAt,
					os.Getpid(),
					cfg.HealthReaderSID,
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

func validateHeartbeatDirectoryIsolation(
	stateDirectory string,
	heartbeatDirectory string,
) error {
	if stateDirectory == "" || heartbeatDirectory == "" {
		return fmt.Errorf(
			"state and heartbeat directories must not be empty",
		)
	}

	stateDirectory = filepath.Clean(stateDirectory)
	heartbeatDirectory = filepath.Clean(heartbeatDirectory)

	if !filepath.IsAbs(stateDirectory) ||
		!filepath.IsAbs(heartbeatDirectory) {
		return fmt.Errorf(
			"state and heartbeat directories must be absolute paths",
		)
	}

	if strings.EqualFold(stateDirectory, heartbeatDirectory) {
		return fmt.Errorf(
			"heartbeat directory must not be the state ledger directory",
		)
	}

	relativeStatePath, err := filepath.Rel(
		heartbeatDirectory,
		stateDirectory,
	)
	if err != nil {
		// Different Windows volumes cannot contain one another.
		return nil
	}

	if relativeStatePath == "." ||
		(relativeStatePath != ".." &&
			!strings.HasPrefix(
				relativeStatePath,
				".."+string(os.PathSeparator),
			)) {
		return fmt.Errorf(
			"heartbeat directory must not be an ancestor of the state ledger directory",
		)
	}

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
		var (
			fw      firewall.Firewall
			manager firewall.LinuxFirewallManager
		)

		switch cfg.LinuxFirewallBackend {
		case config.LinuxFirewallBackendNFTables:
			nftables, err := firewall.NewNFTablesFirewall()
			if err != nil {
				return nil, err
			}

			fw = nftables
			log.Printf("Using configured native nftables backend")

		case config.LinuxFirewallBackendIPTables:
			manager = firewall.LinuxFirewallIPTables

		case config.LinuxFirewallBackendIPTablesNFT:
			manager = firewall.LinuxFirewallIPTablesNFT

		case "":
			return nil, fmt.Errorf(
				"firewall.backend must be configured on Linux; "+
					"expected one of %q, %q or %q",
				config.LinuxFirewallBackendNFTables,
				config.LinuxFirewallBackendIPTables,
				config.LinuxFirewallBackendIPTablesNFT,
			)

		default:
			return nil, fmt.Errorf(
				"unsupported configured Linux firewall backend %q",
				cfg.LinuxFirewallBackend,
			)
		}

		if manager != "" {
			iptables, err := firewall.NewIPTablesFirewall(manager)
			if err != nil {
				return nil, err
			}

			fw = iptables

			log.Printf(
				"Using configured Linux firewall backend %q",
				manager,
			)
		}

		validator, ok := fw.(firewallValidator)
		if !ok {
			return nil, fmt.Errorf(
				"configured Linux firewall backend %q does not support validation",
				cfg.LinuxFirewallBackend,
			)
		}

		if err := validator.Validate(context.Background()); err != nil {
			return nil, fmt.Errorf(
				"validate configured Linux firewall backend %q: %w",
				cfg.LinuxFirewallBackend,
				err,
			)
		}

		return fw, nil

	default:
		return nil, fmt.Errorf(
			"unsupported operating system %q: GitGate firewall backend is available only on Windows and Linux",
			runtime.GOOS,
		)
	}
}
