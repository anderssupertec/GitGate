package app

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Run starts the polling loop.
//
// The first synchronization cycle runs immediately.
// Errors are reported through onError and do not stop subsequent cycles.
// Context cancellation stops the loop without reporting a polling error.
func (p *Poller) Run(
	ctx context.Context,
	interval time.Duration,
	onError func(error),
) error {
	return p.RunWithSuccess(ctx, interval, onError, nil)
}

// RunWithSuccess starts the polling loop and invokes onSuccess only after
// a complete successful polling and firewall reconciliation cycle.
//
// An error returned by onSuccess is reported through onError.
func (p *Poller) RunWithSuccess(
	ctx context.Context,
	interval time.Duration,
	onError func(error),
	onSuccess func(time.Time) error,
) error {
	if p == nil {
		return errors.New("poller is required")
	}
	if ctx == nil {
		return errors.New("context is required")
	}
	if interval <= 0 {
		return errors.New("poll interval must be positive")
	}
	if onError == nil {
		return errors.New("error handler is required")
	}

	if ctx.Err() != nil {
		return nil
	}

	runOnce := func() {
		if ctx.Err() != nil {
			return
		}

		if err := p.PollOnce(ctx, time.Now()); err != nil {
			if ctx.Err() != nil {
				return
			}

			onError(fmt.Errorf("polling cycle: %w", err))
			return
		}

		if ctx.Err() != nil {
			return
		}

		if onSuccess != nil {
			completedAt := time.Now().UTC()

			if err := onSuccess(completedAt); err != nil {
				if ctx.Err() != nil {
					return
				}

				onError(fmt.Errorf("successful cycle callback: %w", err))
			}
		}
	}

	runOnce()

	if ctx.Err() != nil {
		return nil
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil

		case <-ticker.C:
			runOnce()

			if ctx.Err() != nil {
				return nil
			}
		}
	}
}
