package bitbucket

import (
	"context"
	"fmt"
	"sort"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/events"
	"github.com/anderssupertec/GitGate/internal/github"
	"github.com/anderssupertec/GitGate/internal/repository"
)

type snapshot struct {
	client *HTTPClient
	sha    string
}

// BeginSnapshot resolves the branch and pins all reads to one commit.
func (c *HTTPClient) BeginSnapshot(
	ctx context.Context,
) (repository.Snapshot, error) {
	if c == nil {
		return nil, fmt.Errorf("Bitbucket client is required")
	}

	if c.client == nil {
		return nil, fmt.Errorf("Bitbucket HTTP client is required")
	}

	if ctx == nil {
		return nil, fmt.Errorf("context is required")
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sha, err := c.latestCommitSHA(ctx)
	if err != nil {
		return nil, err
	}

	return &snapshot{
		client: c,
		sha:    sha,
	}, nil
}

func (s *snapshot) CommitSHA() string {
	return s.sha
}

func (s *snapshot) LoadServers(
	ctx context.Context,
) ([]domain.Server, error) {
	data, err := s.client.loadFileAtRef(
		ctx,
		"inventory.yaml",
		s.sha,
	)
	if err != nil {
		return nil, fmt.Errorf("load inventory: %w", err)
	}

	servers, err := github.DecodeInventory(data)
	if err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}

	return servers, nil
}

func (s *snapshot) ListAccessFiles(
	ctx context.Context,
) ([]string, error) {
	files, err := s.client.listAccessFilesAtRef(ctx, s.sha)
	if err != nil {
		return nil, err
	}

	sort.Strings(files)
	return files, nil
}

func (s *snapshot) LoadAccessEvents(
	ctx context.Context,
	userFile string,
) ([]domain.AccessEvent, error) {
	if err := validateAccessFilePath(userFile); err != nil {
		return nil, err
	}

	data, err := s.client.loadFileAtRef(ctx, userFile, s.sha)
	if err != nil {
		return nil, fmt.Errorf(
			"load access events from %q: %w",
			userFile,
			err,
		)
	}

	accessEvents, err := events.DecodeAccessEvents(data)
	if err != nil {
		return nil, fmt.Errorf(
			"decode access events from %q: %w",
			userFile,
			err,
		)
	}

	return accessEvents, nil
}

var _ repository.Snapshot = (*snapshot)(nil)