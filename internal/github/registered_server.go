package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

// FindRegisteredServerID returns the ID of a server already registered
// under serverName. It allows the installer to safely resume after a
// partially completed installation.
func (c *HTTPClient) FindRegisteredServerID(
	ctx context.Context,
	serverName string,
) (string, bool, error) {
	if c == nil {
		return "", false, errors.New("GitHub client is required")
	}

	if c.httpClient == nil {
		return "", false, errors.New("GitHub HTTP client is required")
	}

	if ctx == nil {
		return "", false, errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return "", false, err
	}

	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		return "", false, errors.New("server name is required")
	}

	data, _, err := c.getBootstrapFile(ctx, initialInventoryPath)
	if err != nil {
		if isGitHubStatus(err, http.StatusNotFound) {
			return "", false, nil
		}

		return "", false, fmt.Errorf("load control repository inventory: %w", err)
	}

	var inventory bootstrapInventory
	if err := yaml.Unmarshal(data, &inventory); err != nil {
		return "", false, fmt.Errorf("decode control repository inventory: %w", err)
	}

	if inventory.Servers == nil {
		return "", false, errors.New("inventory must contain a servers mapping")
	}

	server, exists := inventory.Servers[serverName]
	if !exists {
		return "", false, nil
	}

	if !isBootstrapUUIDv4(server.ID) {
		return "", false, fmt.Errorf(
			"registered server %q has an invalid UUID",
			serverName,
		)
	}

	_ = domain.ServerStatusActive

	return server.ID, true, nil
}