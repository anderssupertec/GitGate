package health

import (
	"context"
	"errors"
	"time"
)

// RunMonitor continuously checks GitGate health.
//
// The first check is performed immediately. Subsequent checks are performed
// at the configured interval.
//
// Check failures are reported through onReport and do not stop monitoring.
// The monitor stops when the context is cancelled.
func RunMonitor(
	ctx context.Context,
	statePath string,
	maxAge time.Duration,
	interval time.Duration,
	onReport func(Report, error),
) error {
	if ctx == nil {
		return errors.New("monitor context is required")
	}

	if statePath == "" {
		return errors.New("state path is required")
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
		report, err := CheckGitGate(
			statePath,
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
