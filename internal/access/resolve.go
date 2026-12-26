package access

import (
	"errors"
	"sort"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// ResolveTargets resolves server IDs and tags into a fixed list of active servers.
// A server matches if its ID is explicitly selected or it has any selected tag.
func ResolveTargets(selector domain.TargetSelector, servers []domain.Server) ([]domain.Server, error) {
	if len(selector.Servers) == 0 && len(selector.Tags) == 0 {
		return nil, errors.New("at least one server ID or tag is required")
	}

	serverIDs := make(map[string]struct{}, len(selector.Servers))
	for _, id := range selector.Servers {
		serverIDs[id] = struct{}{}
	}

	tags := make(map[string]struct{}, len(selector.Tags))
	for _, tag := range selector.Tags {
		tags[tag] = struct{}{}
	}

	resolved := make([]domain.Server, 0)

	for _, server := range servers {
		if server.Status != domain.ServerStatusActive {
			continue
		}

		_, selectedByID := serverIDs[server.ID]
		selectedByTag := false

		for _, tag := range server.Tags {
			if _, ok := tags[tag]; ok {
				selectedByTag = true
				break
			}
		}

		if selectedByID || selectedByTag {
			resolved = append(resolved, server)
		}
	}

	if len(resolved) == 0 {
		return nil, errors.New("target selector matched no active servers")
	}

	sort.Slice(resolved, func(i, j int) bool {
		return resolved[i].ID < resolved[j].ID
	})

	return resolved, nil
}
