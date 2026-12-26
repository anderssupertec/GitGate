package app

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Run starts the polling loop.
// The first synchronization cycle runs immediately.
// Errors are reported through onError and do not stop subsequent cycles.
// Context cancellation stops the loop without reporting a polling error.
func (p *Poller) Run(
	ctx context.Context,
	interval time.Duration,
	onError func(error),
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
		if err := p.PollOnce(ctx, time.Now()); err != nil {
			if ctx.Err() != nil {
				return
			}

			onError(fmt.Errorf("polling cycle: %w", err))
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
