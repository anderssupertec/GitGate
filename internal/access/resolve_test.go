package access

import (
	"reflect"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestResolveTargets(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-03",
			ID:     "650e8400-e29b-41d4-a716-446655440003",
			Status: domain.ServerStatusActive,
			Tags:   []string{"database"},
		},
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production", "web"},
		},
		{
			Name:   "vps-02",
			ID:     "550e8400-e29b-41d4-a716-446655440002",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
		{
			Name:   "vps-04",
			ID:     "550e8400-e29b-41d4-a716-446655440004",
			Status: domain.ServerStatusDisabled,
			Tags:   []string{"production"},
		},
	}

	selector := domain.TargetSelector{
		Servers: []string{"vps-03"},
		Tags:    []string{"production"},
	}

	resolved, err := ResolveTargets(selector, servers)
	if err != nil {
		t.Fatalf("ResolveTargets() error = %v", err)
	}

	want := []string{
		"550e8400-e29b-41d4-a716-446655440001",
		"550e8400-e29b-41d4-a716-446655440002",
		"650e8400-e29b-41d4-a716-446655440003",
	}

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
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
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
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
	}

	selector := domain.TargetSelector{
		Servers: []string{"vps-999"},
	}

	_, err := ResolveTargets(selector, servers)
	if err == nil {
		t.Fatal("expected an error when no servers match")
	}
}

func TestResolveTargetsExcludesDisabledServers(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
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
