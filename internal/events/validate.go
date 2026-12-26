package events

import (
	"errors"
	"fmt"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// ValidateAccessEvent checks whether an access event is structurally valid.
func ValidateAccessEvent(event domain.AccessEvent) error {
	if event.ID == "" {
		return errors.New("event ID is required")
	}

	if !event.SourceIP.IsValid() {
		return errors.New("valid source IP address is required")
	}

	if event.Protocol != domain.ProtocolTCP &&
		event.Protocol != domain.ProtocolUDP {
		return fmt.Errorf("unsupported protocol: %q", event.Protocol)
	}

	if len(event.Ports) == 0 {
		return errors.New("at least one destination port is required")
	}

	for _, port := range event.Ports {
		if port == 0 {
			return errors.New("destination port must be between 1 and 65535")
		}
	}

	if event.Duration <= 0 {
		return errors.New("duration must be positive")
	}

	if len(event.Targets.Servers) == 0 && len(event.Targets.Tags) == 0 {
		return errors.New("at least one server ID or tag is required")
	}

	return nil
}
