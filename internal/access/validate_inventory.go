package access

import (
	"fmt"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// ValidateInventory checks server inventory integrity.
func ValidateInventory(servers []domain.Server) error {
	seen := make(map[string]struct{}, len(servers))

	for _, server := range servers {
		if server.ID == "" {
			return fmt.Errorf("server ID is required")
		}

		if _, exists := seen[server.ID]; exists {
			return fmt.Errorf("duplicate server ID: %q", server.ID)
		}

		seen[server.ID] = struct{}{}

		if server.Status != domain.ServerStatusActive &&
			server.Status != domain.ServerStatusDisabled {
			return fmt.Errorf("server %q has invalid status: %q", server.ID, server.Status)
		}
	}

	return nil
}
