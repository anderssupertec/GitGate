//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/health"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsMainServiceName = "GitGate"

func runWindowsHealthService(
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

	// Allow the main service to start and complete its first polling cycle.
	startupTimer := time.NewTimer(maxAge)
	defer startupTimer.Stop()

	select {
	case <-ctx.Done():
		return nil
	case <-startupTimer.C:
	}

	restartRequested := false

	return health.RunMonitor(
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

			if err := restartWindowsMainService(ctx); err != nil {
				log.Printf("Restart GitGate service failed: %v", err)
				return
			}

			restartRequested = true
			log.Printf("GitGate service restart requested")
		},
	)
}

func restartWindowsMainService(ctx context.Context) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(windowsMainServiceName)
	if err != nil {
		return fmt.Errorf("open %s service: %w", windowsMainServiceName, err)
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query %s service: %w", windowsMainServiceName, err)
	}

	switch status.State {
	case svc.Stopped:
		return startWindowsMainService(ctx, service)

	case svc.Running:
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop %s service: %w", windowsMainServiceName, err)
		}

	case svc.StartPending, svc.StopPending:
		// Wait for the existing SCM transition to finish.

	default:
		return fmt.Errorf(
			"%s service is in unexpected state %d",
			windowsMainServiceName,
			status.State,
		)
	}

	if err := waitForWindowsServiceState(
		ctx,
		service,
		svc.Stopped,
		30*time.Second,
	); err != nil {
		return err
	}

	return startWindowsMainService(ctx, service)
}

func startWindowsMainService(
	ctx context.Context,
	service *mgr.Service,
) error {
	if err := service.Start(); err != nil {
		return fmt.Errorf("start %s service: %w", windowsMainServiceName, err)
	}

	if err := waitForWindowsServiceState(
		ctx,
		service,
		svc.Running,
		30*time.Second,
	); err != nil {
		return err
	}

	return nil
}

func waitForWindowsServiceState(
	ctx context.Context,
	service *mgr.Service,
	target svc.State,
	timeout time.Duration,
) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf(
				"query %s service state: %w",
				windowsMainServiceName,
				err,
			)
		}

		if status.State == target {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-deadline.C:
			return fmt.Errorf(
				"timed out waiting for %s service state %d; current state is %d",
				windowsMainServiceName,
				target,
				status.State,
			)

		case <-ticker.C:
		}
	}
}
