package access

import (
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestValidateInventory(t *testing.T) {
	servers := []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
		},
		{
			ID:     "server-002",
			Status: domain.ServerStatusDisabled,
		},
	}

	if err := ValidateInventory(servers); err != nil {
		t.Fatalf("ValidateInventory() error = %v", err)
	}
}

func TestValidateInventoryRejectsEmptyID(t *testing.T) {
	servers := []domain.Server{
		{
			Status: domain.ServerStatusActive,
		},
	}

	if err := ValidateInventory(servers); err == nil {
		t.Fatal("expected an error for empty server ID")
	}
}

func TestValidateInventoryRejectsDuplicateID(t *testing.T) {
	servers := []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
		},
		{
			ID:     "server-001",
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
			ID:     "server-001",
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
