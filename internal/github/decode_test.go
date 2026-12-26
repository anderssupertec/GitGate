package github

import (
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestDecodeInventory(t *testing.T) {
	data := []byte(`
servers:
  vps-02:
    id: "a3c5f8e2-7d91-4b60-9e24-123456789abc"
    status: disabled
    tags:
      - production
      - database

  vps-01:
    id: "550e8400-e29b-41d4-a716-446655440000"
    status: active
    tags:
      - production
      - web
`)

	servers, err := DecodeInventory(data)
	if err != nil {
		t.Fatalf("DecodeInventory() error = %v", err)
	}

	if len(servers) != 2 {
		t.Fatalf("servers count = %d, want 2", len(servers))
	}

	if servers[0].Name != "vps-01" {
		t.Errorf("first server name = %q, want vps-01", servers[0].Name)
	}

	if servers[0].ID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("first server ID = %q", servers[0].ID)
	}

	if servers[0].Status != domain.ServerStatusActive {
		t.Errorf("first server status = %q, want active", servers[0].Status)
	}

	if len(servers[0].Tags) != 2 {
		t.Errorf("first server tags count = %d, want 2", len(servers[0].Tags))
	}

	if servers[1].Name != "vps-02" {
		t.Errorf("second server name = %q, want vps-02", servers[1].Name)
	}

	if servers[1].ID != "a3c5f8e2-7d91-4b60-9e24-123456789abc" {
		t.Errorf("second server ID = %q", servers[1].ID)
	}

	if servers[1].Status != domain.ServerStatusDisabled {
		t.Errorf("second server status = %q, want disabled", servers[1].Status)
	}
}

func TestDecodeInventoryEmptyServers(t *testing.T) {
	data := []byte("servers: {}")

	servers, err := DecodeInventory(data)
	if err != nil {
		t.Fatalf("DecodeInventory() error = %v", err)
	}

	if len(servers) != 0 {
		t.Errorf("servers count = %d, want 0", len(servers))
	}
}

func TestDecodeInventoryMissingServers(t *testing.T) {
	data := []byte("other: value")

	_, err := DecodeInventory(data)
	if err == nil {
		t.Fatal("expected error for missing servers map")
	}
}

func TestDecodeInventoryInvalidYAML(t *testing.T) {
	data := []byte("servers: [")

	_, err := DecodeInventory(data)
	if err == nil {
		t.Fatal("expected YAML decoding error")
	}
}
