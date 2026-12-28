package health

import (
	"context"
	"errors"
	"time"
)

// RunMonitor continuously checks GitGate health using the legacy state path.
func RunMonitor(
	ctx context.Context,
	statePath string,
	maxAge time.Duration,
	interval time.Duration,
	onReport func(Report, error),
) error {
	if statePath == "" {
		return errors.New("state path is required")
	}

	return RunMonitorAt(
		ctx,
		HeartbeatPath(statePath),
		maxAge,
		interval,
		onReport,
	)
}

// RunMonitorAt continuously checks GitGate health using the exact heartbeat path.
//
// The first check is performed immediately. Subsequent checks are performed
// at the configured interval. Check failures are reported through onReport
// and do not stop monitoring. The monitor stops when the context is cancelled.
func RunMonitorAt(
	ctx context.Context,
	heartbeatPath string,
	maxAge time.Duration,
	interval time.Duration,
	onReport func(Report, error),
) error {
	if ctx == nil {
		return errors.New("monitor context is required")
	}

	if heartbeatPath == "" {
		return errors.New("heartbeat path is required")
	}

	if maxAge <= 0 {
		return errors.New("maximum heartbeat age must be greater than zero")
	}

	if interval <= 0 {
		return errors.New("monitor interval must be greater than zero")
	}

	if onReport == nil {
		return errors.New("monitor report callback is required")
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	check := func() {
		report, err := CheckGitGateAt(
			heartbeatPath,
			time.Now().UTC(),
			maxAge,
		)

		onReport(report, err)
	}

	check()

	for {
		select {
		case <-ctx.Done():
			return nil

		case <-ticker.C:
			check()
		}
	}
}
