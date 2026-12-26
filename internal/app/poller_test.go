package app

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/access"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/github"
)

type mockPollerClient struct {
	servers         []domain.Server
	files           []string
	events          map[string][]domain.AccessEvent
	serversErr      error
	filesErr        error
	accessEventsErr error
}

func (m *mockPollerClient) BeginSnapshot(
	ctx context.Context,
) (github.Snapshot, error) {
	return &mockPollerSnapshot{base: m}, nil
}

type mockPollerSnapshot struct {
	base *mockPollerClient
}

func (m *mockPollerSnapshot) CommitSHA() string {
	return "test-commit"
}

func (m *mockPollerSnapshot) LoadServers(
	ctx context.Context,
) ([]domain.Server, error) {
	if m.base.serversErr != nil {
		return nil, m.base.serversErr
	}
	return m.base.servers, nil
}

func (m *mockPollerSnapshot) ListAccessFiles(
	ctx context.Context,
) ([]string, error) {
	if m.base.filesErr != nil {
		return nil, m.base.filesErr
	}
	return m.base.files, nil
}

func (m *mockPollerSnapshot) LoadAccessEvents(
	ctx context.Context,
	userFile string,
) ([]domain.AccessEvent, error) {
	if m.base.accessEventsErr != nil {
		return nil, m.base.accessEventsErr
	}
	return m.base.events[userFile], nil
}

func newPollerTest(t *testing.T) (
	*Poller,
	*mockFirewall,
	*mockPollerClient,
) {
	t.Helper()

	client := &mockPollerClient{
		servers: []domain.Server{
			{
				Name:   "server-001",
				ID:     testServerUUID,
				Status: domain.ServerStatusActive,
			},
		},
		files: []string{"access/alice.yaml"},
		events: map[string][]domain.AccessEvent{
			"access/alice.yaml": {
				{
					ID: "000001",
					Targets: domain.TargetSelector{
						Servers: []string{"server-001"},
					},
					SourceIP: netip.MustParseAddr("203.0.113.10"),
					Protocol: domain.ProtocolTCP,
					Ports:    []uint16{443},
					Duration: time.Hour,
				},
			},
		},
	}

	fw := &mockFirewall{}

	poller := &Poller{
		Client:       client,
		Store:        openExpiryTestStore(t),
		Firewall:     fw,
		ServerID:     testServerUUID,
		GlobalMaxTTL: 24 * time.Hour,
	}

	return poller, fw, client
}

func TestPollerAcceptsAndReconcilesGrants(t *testing.T) {
	poller, fw, _ := newPollerTest(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("PollOnce() error = %v", err)
	}

	grants, err := poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(grants) != 1 {
		t.Fatalf("grants count = %d, want 1", len(grants))
	}

	if grants[0].Status != domain.GrantStatusActive {
		t.Errorf("grant status = %q, want %q", grants[0].Status, domain.GrantStatusActive)
	}

	if !grants[0].FirstSeenAt.Equal(now) {
		t.Errorf("FirstSeenAt = %v, want %v", grants[0].FirstSeenAt, now)
	}

	if want := now.Add(time.Hour); !grants[0].ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grants[0].ExpiresAt, want)
	}

	if len(fw.allowed) != 1 {
		t.Errorf("Allow calls = %d, want 1", len(fw.allowed))
	}
}

func TestPollerSkipsEventsForOtherServers(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	otherUUID := "550e8400-e29b-41d4-a716-446655440002"
	client.servers = append(client.servers, domain.Server{
		Name:   "server-002",
		ID:     otherUUID,
		Status: domain.ServerStatusActive,
	})
	client.events["access/alice.yaml"] = []domain.AccessEvent{
		{
			ID: "000002",
			Targets: domain.TargetSelector{
				Servers: []string{"server-002"},
			},
			SourceIP: netip.MustParseAddr("203.0.113.20"),
			Protocol: domain.ProtocolTCP,
			Ports:    []uint16{443},
			Duration: time.Hour,
		},
	}

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("PollOnce() error = %v", err)
	}

	grants, err := poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(grants) != 0 {
		t.Fatalf("grants count = %d, want 0", len(grants))
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
}

func TestPollerRejectsLocalServerMissingFromInventory(t *testing.T) {
	poller, fw, client := newPollerTest(t)
	poller.ServerID = "550e8400-e29b-41d4-a716-446655440099"

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)
	if err == nil {
		t.Fatal("PollOnce() error = nil, want missing local server error")
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}

	_ = client
}

func TestPollerSkipsPreviouslyAcceptedEvents(t *testing.T) {
	poller, fw, _ := newPollerTest(t)

	firstPoll := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), firstPoll); err != nil {
		t.Fatalf("first PollOnce() error = %v", err)
	}

	secondPoll := firstPoll.Add(30 * time.Minute)

	if err := poller.PollOnce(context.Background(), secondPoll); err != nil {
		t.Fatalf("second PollOnce() error = %v", err)
	}

	grants, err := poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(grants) != 1 {
		t.Fatalf("grants count = %d, want 1", len(grants))
	}

	if !grants[0].FirstSeenAt.Equal(firstPoll) {
		t.Errorf("FirstSeenAt = %v, want original value %v", grants[0].FirstSeenAt, firstPoll)
	}

	if want := firstPoll.Add(time.Hour); !grants[0].ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want original expiry %v", grants[0].ExpiresAt, want)
	}

	if len(fw.allowed) != 2 {
		t.Errorf("Allow calls = %d, want 2 (idempotent reconciliation)", len(fw.allowed))
	}
}

func TestPollerRejectsModifiedEvent(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("first PollOnce() error = %v", err)
	}

	client.events["access/alice.yaml"][0].Ports = []uint16{8443}

	err := poller.PollOnce(context.Background(), now.Add(time.Minute))

	if !errors.Is(err, access.ErrEventIntegrityViolation) {
		t.Fatalf("second PollOnce() error = %v, want ErrEventIntegrityViolation", err)
	}

	grants, loadErr := poller.Store.LoadGrants(context.Background())
	if loadErr != nil {
		t.Fatalf("LoadGrants() error = %v", loadErr)
	}

	if len(grants) != 1 {
		t.Errorf("grants count = %d, want 1", len(grants))
	}

	if len(fw.allowed) != 1 {
		t.Errorf("Allow calls = %d, want 1 (second reconciliation must not run)", len(fw.allowed))
	}
}

func TestPollerDoesNotReconcileWhenSnapshotCreationFails(t *testing.T) {
	poller, fw, _ := newPollerTest(t)

	expectedErr := errors.New("simulated snapshot creation failure")
	poller.Client = &failingSnapshotClient{err: expectedErr}

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf("PollOnce() error = %v, want %v", err, expectedErr)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}
}

type failingSnapshotClient struct {
	err error
}

func (m *failingSnapshotClient) BeginSnapshot(
	ctx context.Context,
) (github.Snapshot, error) {
	return nil, m.err
}

func TestPollerDoesNotReconcileWhenInventoryLoadFails(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	expectedErr := errors.New("simulated inventory load failure")
	client.serversErr = expectedErr

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf("PollOnce() error = %v, want %v", err, expectedErr)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}
}

func TestPollerDoesNotReconcileWhenAccessFileListingFails(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	expectedErr := errors.New("simulated access file listing failure")
	client.filesErr = expectedErr

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf("PollOnce() error = %v, want %v", err, expectedErr)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}
}

func TestPollerDoesNotReconcileWhenAccessEventLoadFails(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	expectedErr := errors.New("simulated access event load failure")
	client.accessEventsErr = expectedErr

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf("PollOnce() error = %v, want %v", err, expectedErr)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}
}

func TestPollerRejectsNilSnapshot(t *testing.T) {
	poller, fw, _ := newPollerTest(t)
	poller.Client = nilSnapshotClient{}

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)

	if err == nil {
		t.Fatal("PollOnce() error = nil, want nil snapshot error")
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}
}

type nilSnapshotClient struct{}

func (nilSnapshotClient) BeginSnapshot(
	ctx context.Context,
) (github.Snapshot, error) {
	return nil, nil
}
