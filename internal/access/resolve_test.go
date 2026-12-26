package access

import (
	"reflect"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestResolveTargets(t *testing.T) {
	servers := []domain.Server{
		{
			ID:     "server-003",
			Status: domain.ServerStatusActive,
			Tags:   []string{"database"},
		},
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production", "web"},
		},
		{
			ID:     "server-002",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
		{
			ID:     "server-004",
			Status: domain.ServerStatusDisabled,
			Tags:   []string{"production"},
		},
	}

	selector := domain.TargetSelector{
		Servers: []string{"server-003"},
		Tags:    []string{"production"},
	}

	resolved, err := ResolveTargets(selector, servers)
	if err != nil {
		t.Fatalf("ResolveTargets() error = %v", err)
	}

	want := []string{"server-001", "server-002", "server-003"}

	got := make([]string, len(resolved))
	for i, server := range resolved {
		got[i] = server.ID
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("ResolveTargets() = %v, want %v", got, want)
	}
}

func TestResolveTargetsRejectsEmptySelector(t *testing.T) {
	_, err := ResolveTargets(domain.TargetSelector{}, []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
		},
	})

	if err == nil {
		t.Fatal("expected an error for an empty selector")
	}
}

func TestResolveTargetsRejectsNoMatches(t *testing.T) {
	servers := []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
	}

	selector := domain.TargetSelector{
		Servers: []string{"server-999"},
	}

	_, err := ResolveTargets(selector, servers)
	if err == nil {
		t.Fatal("expected an error when no servers match")
	}
}

func TestResolveTargetsExcludesDisabledServers(t *testing.T) {
	servers := []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusDisabled,
			Tags:   []string{"production"},
		},
	}

	selector := domain.TargetSelector{
		Tags: []string{"production"},
	}

	_, err := ResolveTargets(selector, servers)
	if err == nil {
		t.Fatal("expected an error when only disabled servers match")
	}
}
