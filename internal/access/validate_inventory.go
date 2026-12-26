package access

import (
	"fmt"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// ValidateInventory checks server inventory integrity.
func ValidateInventory(servers []domain.Server) error {
	seenNames := make(map[string]struct{}, len(servers))
	seenIDs := make(map[string]struct{}, len(servers))

	for _, server := range servers {
		if server.Name == "" {
			return fmt.Errorf("server name is required")
		}

		if _, exists := seenNames[server.Name]; exists {
			return fmt.Errorf("duplicate server name: %q", server.Name)
		}
		seenNames[server.Name] = struct{}{}

		if !isUUIDv4(server.ID) {
			return fmt.Errorf(
				"server %q has invalid UUIDv4: %q",
				server.Name,
				server.ID,
			)
		}

		if _, exists := seenIDs[server.ID]; exists {
			return fmt.Errorf("duplicate server ID: %q", server.ID)
		}
		seenIDs[server.ID] = struct{}{}

		if server.Status != domain.ServerStatusActive &&
			server.Status != domain.ServerStatusDisabled {
			return fmt.Errorf(
				"server %q has invalid status: %q",
				server.Name,
				server.Status,
			)
		}
	}

	return nil
}

func isUUIDv4(value string) bool {
	if len(value) != 36 {
		return false
	}

	for i := 0; i < len(value); i++ {
		switch i {
		case 8, 13, 18, 23:
			if value[i] != '-' {
				return false
			}
		default:
			if !isHex(value[i]) {
				return false
			}
		}
	}

	if value[14] != '4' {
		return false
	}

	switch value[19] {
	case '8', '9', 'a', 'A', 'b', 'B':
		return true
	default:
		return false
	}
}

func isHex(char byte) bool {
	return (char >= '0' && char <= '9') ||
		(char >= 'a' && char <= 'f') ||
		(char >= 'A' && char <= 'F')
}
