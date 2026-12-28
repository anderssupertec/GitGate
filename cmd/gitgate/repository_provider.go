package main

import (
	"fmt"

	"github.com/anderssupertec/GitGate/internal/config"
)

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
