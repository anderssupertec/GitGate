package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/anderssupertec/GitGate/internal/bitbucket"
	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/forgejo"
	"github.com/anderssupertec/GitGate/internal/gitea"
	"github.com/anderssupertec/GitGate/internal/github"
	"github.com/anderssupertec/GitGate/internal/gitlab"
	"github.com/anderssupertec/GitGate/internal/repository"
)

func newRepositoryBootstrapper(
	provider string,
	repositoryValue string,
	branch string,
	token string,
	httpClient *http.Client,
) (repository.Bootstrapper, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))

	if err := validateRepositoryProvider(provider); err != nil {
		return nil, err
	}

	if strings.TrimSpace(branch) == "" {
		return nil, fmt.Errorf("repository branch is required")
	}

	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("repository bootstrap token is required")
	}

	switch provider {
	case config.RepositoryProviderGitHub:
		if err := validateInstallRepository(repositoryValue); err != nil {
			return nil, err
		}

		client, err := github.NewHTTPClientForBranch(
			repositoryValue,
			branch,
			token,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize GitHub bootstrap client: %w", err)
		}

		return github.NewBootstrapProvider(client), nil

	case config.RepositoryProviderGitLab:
		if err := validateInstallRepositoryURL(repositoryValue); err != nil {
			return nil, err
		}

		client, err := gitlab.NewHTTPClient(
			repositoryValue,
			branch,
			token,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize GitLab bootstrap client: %w", err)
		}

		return gitlab.NewBootstrapProvider(client), nil

	case config.RepositoryProviderGitea:
		if err := validateInstallRepositoryURL(repositoryValue); err != nil {
			return nil, err
		}

		client, err := gitea.NewHTTPClient(
			repositoryValue,
			branch,
			token,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Gitea bootstrap client: %w", err)
		}

		return gitea.NewBootstrapProvider(client), nil

	case config.RepositoryProviderForgejo:
		if err := validateInstallRepositoryURL(repositoryValue); err != nil {
			return nil, err
		}

		client, err := forgejo.NewHTTPClient(
			repositoryValue,
			branch,
			token,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Forgejo bootstrap client: %w", err)
		}

		return forgejo.NewBootstrapProvider(client), nil

	case config.RepositoryProviderBitbucket:
		if err := validateInstallRepositoryURL(repositoryValue); err != nil {
			return nil, err
		}

		client, err := bitbucket.NewHTTPClient(
			repositoryValue,
			branch,
			token,
			httpClient,
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Bitbucket bootstrap client: %w", err)
		}

		return bitbucket.NewBootstrapProvider(client), nil

	default:
		return nil, fmt.Errorf("unsupported repository provider %q", provider)
	}
}

func validateInstallRepositoryURL(value string) error {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("--repository URL must not contain whitespace")
	}

	parsed, err := url.Parse(value)
	if err != nil {
		return fmt.Errorf("invalid --repository URL: %w", err)
	}

	if (parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return fmt.Errorf(
			"--repository must be an absolute HTTP or HTTPS URL without credentials, query or fragment",
		)
	}

	return nil
}
