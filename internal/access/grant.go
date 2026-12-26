package access

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/events"
)

// CreateGrant validates an access event and creates an immutable grant snapshot.
func CreateGrant(
	identity domain.EventIdentity,
	event domain.AccessEvent,
	servers []domain.Server,
	firstSeenAt time.Time,
) (domain.Grant, error) {
	if identity.UserFile == "" {
		return domain.Grant{}, errors.New("user file is required")
	}

	if identity.EventID == "" {
		return domain.Grant{}, errors.New("event identity is required")
	}

	if identity.EventID != event.ID {
		return domain.Grant{}, errors.New("event ID does not match event identity")
	}

	if err := events.ValidateAccessEvent(event); err != nil {
		return domain.Grant{}, fmt.Errorf("invalid access event: %w", err)
	}

	if err := ValidateInventory(servers); err != nil {
		return domain.Grant{}, fmt.Errorf("invalid server inventory: %w", err)
	}

	resolved, err := ResolveTargets(event.Targets, servers)
	if err != nil {
		return domain.Grant{}, fmt.Errorf("resolve targets: %w", err)
	}

	fingerprint, err := events.CalculateFingerprint(event)
	if err != nil {
		return domain.Grant{}, fmt.Errorf("calculate event fingerprint: %w", err)
	}

	expiresAt, err := CalculateExpiry(firstSeenAt, event.Duration)
	if err != nil {
		return domain.Grant{}, fmt.Errorf("calculate grant expiry: %w", err)
	}

	resources := make([]domain.Resource, 0, len(resolved)*len(event.Ports))

	for _, server := range resolved {
		for _, port := range event.Ports {
			resources = append(resources, domain.Resource{
				ServerID:        server.ID,
				SourceIP:        event.SourceIP,
				Protocol:        event.Protocol,
				DestinationPort: port,
			})
		}
	}

	sort.Slice(resources, func(i, j int) bool {
		if resources[i].ServerID != resources[j].ServerID {
			return resources[i].ServerID < resources[j].ServerID
		}
		return resources[i].DestinationPort < resources[j].DestinationPort
	})

	return domain.Grant{
		Identity:    identity,
		Fingerprint: fingerprint,
		FirstSeenAt: firstSeenAt,
		ExpiresAt:   expiresAt,
		Resources:   resources,
		Status:      domain.GrantStatusAccepted,
	}, nil
}
