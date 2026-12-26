package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/github"
)

// blockingPollerClient blocks the first snapshot acquisition until released.
type blockingPollerClient struct {
	base *mockPollerClient

	beginSnapshotCalls atomic.Int32
	firstCallEntered   chan struct{}
	releaseFirstCall   chan struct{}
}

func (m *blockingPollerClient) BeginSnapshot(
	ctx context.Context,
) (github.Snapshot, error) {
	call := m.beginSnapshotCalls.Add(1)

	if call == 1 {
		close(m.firstCallEntered)
		<-m.releaseFirstCall
	}

	return m.base.BeginSnapshot(ctx)
}

func TestPollerSerializesConcurrentPollOnceCalls(t *testing.T) {
	poller, _, baseClient := newPollerTest(t)

	client := &blockingPollerClient{
		base:             baseClient,
		firstCallEntered: make(chan struct{}),
		releaseFirstCall: make(chan struct{}),
	}

	poller.Client = client

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	firstDone := make(chan error, 1)
	secondDone := make(chan error, 1)
	secondStarted := make(chan struct{})

	go func() {
		firstDone <- poller.PollOnce(context.Background(), now)
	}()

	select {
	case <-client.firstCallEntered:
	case <-time.After(2 * time.Second):
		close(client.releaseFirstCall)
		t.Fatal("first PollOnce() did not reach BeginSnapshot()")
	}

	go func() {
		close(secondStarted)
		secondDone <- poller.PollOnce(context.Background(), now)
	}()

	select {
	case <-secondStarted:
	case <-time.After(2 * time.Second):
		close(client.releaseFirstCall)
		t.Fatal("second PollOnce() did not start")
	}

	select {
	case err := <-secondDone:
		close(client.releaseFirstCall)

		if err != nil {
			t.Fatalf("second PollOnce() error = %v", err)
		}

		t.Fatal("second PollOnce() completed while the first call was blocked")
	case <-time.After(50 * time.Millisecond):
		// The second call is correctly waiting for the first call.
	}

	close(client.releaseFirstCall)

	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first PollOnce() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first PollOnce() did not finish")
	}

	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second PollOnce() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second PollOnce() did not finish")
	}

	if got := client.beginSnapshotCalls.Load(); got != 2 {
		t.Errorf("BeginSnapshot() calls = %d, want 2", got)
	}
}
