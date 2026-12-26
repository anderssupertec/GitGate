package access

import (
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestValidateInventory(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
		{
			Name:   "vps-02",
			ID:     "550e8400-e29b-41d4-a716-446655440002",
			Status: domain.ServerStatusDisabled,
		},
	}

	if err := ValidateInventory(servers); err != nil {
		t.Fatalf("ValidateInventory() error = %v", err)
	}
}

func TestValidateInventoryRejectsEmptyName(t *testing.T) {
	servers := []domain.Server{
		{
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
	}

	if err := ValidateInventory(servers); err == nil {
		t.Fatal("expected an error for empty server name")
	}
}

func TestValidateInventoryRejectsDuplicateName(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440002",
			Status: domain.ServerStatusDisabled,
		},
	}

	if err := ValidateInventory(servers); err == nil {
		t.Fatal("expected an error for duplicate server name")
	}
}

func TestValidateInventoryRejectsInvalidUUID(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-01",
			ID:     "server-001",
			Status: domain.ServerStatusActive,
		},
	}

	if err := ValidateInventory(servers); err == nil {
		t.Fatal("expected an error for invalid UUIDv4")
	}
}

func TestValidateInventoryRejectsDuplicateID(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
		{
			Name:   "vps-02",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusDisabled,
		},
	}

	if err := ValidateInventory(servers); err == nil {
		t.Fatal("expected an error for duplicate server ID")
	}
}

func TestValidateInventoryRejectsInvalidStatus(t *testing.T) {
	servers := []domain.Server{
		{
			Name:   "vps-01",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatus("unknown"),
		},
	}

	if err := ValidateInventory(servers); err == nil {
		t.Fatal("expected an error for invalid server status")
	}
}

func TestValidateInventoryAcceptsEmptyInventory(t *testing.T) {
	if err := ValidateInventory([]domain.Server{}); err != nil {
		t.Fatalf("empty inventory should be valid: %v", err)
	}
}
