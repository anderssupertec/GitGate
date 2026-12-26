package github

import (
	"fmt"
	"sort"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

type inventoryServerYAML struct {
	Status domain.ServerStatus `yaml:"status"`
	Tags   []string            `yaml:"tags"`
}

type inventoryYAML struct {
	Servers map[string]inventoryServerYAML `yaml:"servers"`
}

// DecodeInventory decodes the server inventory YAML file.
func DecodeInventory(data []byte) ([]domain.Server, error) {
	var decoded inventoryYAML

	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}

	if decoded.Servers == nil {
		return nil, fmt.Errorf("decode inventory: servers map is required")
	}

	ids := make([]string, 0, len(decoded.Servers))
	for id := range decoded.Servers {
		ids = append(ids, id)
	}

	sort.Strings(ids)

	servers := make([]domain.Server, 0, len(ids))

	for _, id := range ids {
		entry := decoded.Servers[id]

		servers = append(servers, domain.Server{
			ID:     id,
			Status: entry.Status,
			Tags:   entry.Tags,
		})
	}

	return servers, nil
}
