//go:build linux

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/health"
)

const (
	linuxMainServiceUnit = "gitgate.service"
	linuxRestartTimeout  = 30 * time.Second
)

func runLinuxService(
	name string,
	run func(context.Context) error,
) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("Linux service name is required")
	}

	if run == nil {
		return fmt.Errorf("Linux service runner is required")
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	log.Printf("Starting Linux service workload: %s", name)

	if err := run(ctx); err != nil {
		return err
	}

	log.Printf("Linux service workload stopped: %s", name)
	return nil
}

func runLinuxHealthService(
	ctx context.Context,
	configPath string,
) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load health service configuration: %w", err)
	}

	heartbeatPath := cfg.EffectiveHeartbeatPath()
	maxAge := cfg.PollInterval * 3

	if maxAge <= 0 {
		return fmt.Errorf("invalid health heartbeat maximum age")
	}

	log.Printf(
		"GitGateHealth started: heartbeat=%s poll_interval=%s maximum_age=%s",
		heartbeatPath,
		cfg.PollInterval,
		maxAge,
	)

	// Allow the main service to complete its first polling cycle.
	startupTimer := time.NewTimer(maxAge)
	defer startupTimer.Stop()

	select {
	case <-ctx.Done():
		return nil
	case <-startupTimer.C:
	}

	restartRequested := false

	return health.RunMonitorAt(
		ctx,
		heartbeatPath,
		maxAge,
		cfg.PollInterval,
		func(report health.Report, checkErr error) {
			if checkErr != nil {
				log.Printf("GitGate health check failed: %v", checkErr)
			}

			if report.State == health.StateHealthy {
				if restartRequested {
					log.Printf("GitGate health recovered")
					restartRequested = false
				}
				return
			}

			log.Printf(
				"GitGate is unhealthy: state=%s reason=%s",
				report.State,
				report.Reason,
			)

			if restartRequested {
				return
			}

			restartCtx, cancel := context.WithTimeout(
				ctx,
				linuxRestartTimeout,
			)
			defer cancel()

			if err := restartLinuxMainService(restartCtx); err != nil {
				log.Printf("Restart GitGate service failed: %v", err)
				return
			}

			restartRequested = true
			log.Printf("GitGate service restart requested")
		},
	)
}

func restartLinuxMainService(ctx context.Context) error {
	output, err := exec.CommandContext(
		ctx,
		"systemctl",
		"restart",
		linuxMainServiceUnit,
	).CombinedOutput()

	if err != nil {
		details := strings.TrimSpace(string(output))
		if details != "" {
			return fmt.Errorf(
				"systemctl restart %s: %w: %s",
				linuxMainServiceUnit,
				err,
				details,
			)
		}

		return fmt.Errorf(
			"systemctl restart %s: %w",
			linuxMainServiceUnit,
			err,
		)
	}

	return nil
}
