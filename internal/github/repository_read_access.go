package github

import (
	"context"
	"errors"
	"fmt"
)

// ValidateRepositoryReadAccess verifies that the configured token can read
// and decode the control repository inventory.
//
// This method does not verify whether the token has write permissions.
// Fine-grained token permissions must be configured separately.
func (c *HTTPClient) ValidateRepositoryReadAccess(ctx context.Context) error {
	if c == nil {
		return errors.New("GitHub client is required")
	}

	if c.httpClient == nil {
		return errors.New("GitHub HTTP client is required")
	}

	if ctx == nil {
		return errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	servers, err := c.LoadServers(ctx)
	if err != nil {
		return fmt.Errorf("verify GitHub repository read access: %w", err)
	}

	_ = servers

	return nil
}
