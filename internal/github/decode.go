package github

import (
	"fmt"
	"sort"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

type inventoryServerYAML struct {
	ID     string              `yaml:"id"`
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

	names := make([]string, 0, len(decoded.Servers))
	for name := range decoded.Servers {
		names = append(names, name)
	}

	sort.Strings(names)

	servers := make([]domain.Server, 0, len(names))

	for _, name := range names {
		entry := decoded.Servers[name]

		servers = append(servers, domain.Server{
			Name:   name,
			ID:     entry.ID,
			Status: entry.Status,
			Tags:   entry.Tags,
		})
	}

	return servers, nil
}
