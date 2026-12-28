package main

import (
	"fmt"
	"net/http"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/github"
	"github.com/anderssupertec/GitGate/internal/repository"
)

// newRepositoryReader creates the configured repository provider.
func newRepositoryReader(
	cfg config.Config,
	httpClient *http.Client,
) (repository.Reader, error) {
	provider := cfg.EffectiveRepositoryProvider()

	if err := validateRepositoryProvider(provider); err != nil {
		return nil, err
	}

	switch provider {
	case config.RepositoryProviderGitHub:
		reader, err := github.NewHTTPClientFromCredentialForBranch(
			cfg.ControlRepo,
			cfg.Branch,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize GitHub repository provider: %w", err)
		}

		return reader, nil

	default:
		return nil, fmt.Errorf(
			"repository provider %q is not implemented yet",
			provider,
		)
	}
}

func validateRepositoryProvider(provider string) error {
	switch provider {
	case config.RepositoryProviderGitHub:
		return nil
	case config.RepositoryProviderGitLab,
		config.RepositoryProviderGitea,
		config.RepositoryProviderForgejo,
		config.RepositoryProviderBitbucket:
		return fmt.Errorf(
			"repository provider %q is not implemented yet",
			provider,
		)
	default:
		return fmt.Errorf("unsupported repository provider %q", provider)
	}
}
