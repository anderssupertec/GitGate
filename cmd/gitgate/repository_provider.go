package main

import (
	"fmt"
	"net/http"

	"github.com/anderssupertec/GitGate/internal/bitbucket"
	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/forgejo"
	"github.com/anderssupertec/GitGate/internal/gitea"
	"github.com/anderssupertec/GitGate/internal/github"
	"github.com/anderssupertec/GitGate/internal/gitlab"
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

	case config.RepositoryProviderGitLab:
		reader, err := gitlab.NewHTTPClientFromCredentialForBranch(
			cfg.EffectiveRepositoryURL(),
			cfg.Branch,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize GitLab repository provider: %w", err)
		}
		return reader, nil

	case config.RepositoryProviderGitea:
		reader, err := gitea.NewHTTPClientFromCredentialForBranch(
			cfg.EffectiveRepositoryURL(),
			cfg.Branch,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Gitea repository provider: %w", err)
		}
		return reader, nil

	case config.RepositoryProviderForgejo:
		reader, err := forgejo.NewHTTPClientFromCredentialForBranch(
			cfg.EffectiveRepositoryURL(),
			cfg.Branch,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Forgejo repository provider: %w", err)
		}
		return reader, nil

	case config.RepositoryProviderBitbucket:
		reader, err := bitbucket.NewHTTPClientFromCredentialForBranch(
			cfg.EffectiveRepositoryURL(),
			cfg.Branch,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Bitbucket repository provider: %w", err)
		}
		return reader, nil

	default:
		return nil, fmt.Errorf("unsupported repository provider %q", provider)
	}
}

func validateRepositoryProvider(provider string) error {
	switch provider {
	case config.RepositoryProviderGitHub,
		config.RepositoryProviderGitLab,
		config.RepositoryProviderGitea,
		config.RepositoryProviderForgejo,
		config.RepositoryProviderBitbucket:
		return nil

	default:
		return fmt.Errorf("unsupported repository provider %q", provider)
	}
}
