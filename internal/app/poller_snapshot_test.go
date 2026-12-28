package app

import (
	"context"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/repository"
)

type sequentialSnapshotClient struct {
	snapshots []*recordingSnapshot
	calls     int
}

func (c *sequentialSnapshotClient) BeginSnapshot(
	ctx context.Context,
) (repository.Snapshot, error) {
	if c.calls >= len(c.snapshots) {
		return nil, context.Canceled
	}

	snapshot := c.snapshots[c.calls]
	c.calls++

	return snapshot, nil
}

type recordingSnapshot struct {
	sha          string
	serversCalls int
	filesCalls   int
	eventsCalls  int
}

func (s *recordingSnapshot) CommitSHA() string {
	return s.sha
}

func (s *recordingSnapshot) LoadServers(
	ctx context.Context,
) ([]domain.Server, error) {
	s.serversCalls++

	return []domain.Server{
		{
			Name:   "server-001",
			ID:     testServerUUID,
			Status: domain.ServerStatusActive,
		},
	}, nil
}

func (s *recordingSnapshot) ListAccessFiles(
	ctx context.Context,
) ([]string, error) {
	s.filesCalls++
	return []string{}, nil
}

func (s *recordingSnapshot) LoadAccessEvents(
	ctx context.Context,
	userFile string,
) ([]domain.AccessEvent, error) {
	s.eventsCalls++
	return []domain.AccessEvent{}, nil
}

func TestPollerUsesNewSnapshotForEachCycle(t *testing.T) {
	first := &recordingSnapshot{
		sha: "1111111111111111111111111111111111111111",
	}
	second := &recordingSnapshot{
		sha: "2222222222222222222222222222222222222222",
	}

	client := &sequentialSnapshotClient{
		snapshots: []*recordingSnapshot{first, second},
	}

	poller, _, _ := newPollerTest(t)
	poller.Client = client

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("first PollOnce() error = %v", err)
	}

	if err := poller.PollOnce(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatalf("second PollOnce() error = %v", err)
	}

	if client.calls != 2 {
		t.Fatalf("BeginSnapshot() calls = %d, want 2", client.calls)
	}

	for name, snapshot := range map[string]*recordingSnapshot{
		"first":  first,
		"second": second,
	} {
		if snapshot.serversCalls != 1 {
			t.Errorf(
				"%s snapshot LoadServers() calls = %d, want 1",
				name,
				snapshot.serversCalls,
			)
		}

		if snapshot.filesCalls != 1 {
			t.Errorf(
				"%s snapshot ListAccessFiles() calls = %d, want 1",
				name,
				snapshot.filesCalls,
			)
		}

		if snapshot.eventsCalls != 0 {
			t.Errorf(
				"%s snapshot LoadAccessEvents() calls = %d, want 0",
				name,
				snapshot.eventsCalls,
			)
		}
	}

	if first.CommitSHA() == second.CommitSHA() {
		t.Fatal("test snapshots must have different commit SHAs")
	}
}
