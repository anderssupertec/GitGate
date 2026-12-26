package app

import (
	"context"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/github"
)

type blockingRunPollerClient struct {
	entered chan struct{}
}

func (m *blockingRunPollerClient) BeginSnapshot(
	ctx context.Context,
) (github.Snapshot, error) {
	close(m.entered)

	<-ctx.Done()

	return nil, ctx.Err()
}

func TestPollerRunStopsWhenContextIsCancelledDuringPolling(t *testing.T) {
	poller, _, _ := newPollerTest(t)

	client := &blockingRunPollerClient{
		entered: make(chan struct{}),
	}

	poller.Client = client

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	reportedErrors := make(chan error, 1)

	go func() {
		runDone <- poller.Run(
			ctx,
			time.Hour,
			func(err error) {
				reportedErrors <- err
			},
		)
	}()

	select {
	case <-client.entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("polling did not start")
	}

	cancel()

	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run() error = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not stop after context cancellation")
	}

	select {
	case err := <-reportedErrors:
		t.Errorf("error handler was called during shutdown: %v", err)
	default:
	}
}
