package main

import (
	"net/http"
	"testing"

	"github.com/anderssupertec/GitGate/internal/config"
)

func TestNewRepositoryBootstrapper(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		repository string
	}{
		{
			name:       "GitHub",
			provider:   config.RepositoryProviderGitHub,
			repository: "organization/control",
		},
		{
			name:       "GitLab",
			provider:   config.RepositoryProviderGitLab,
			repository: "https://gitlab.example.com/group/control",
		},
		{
			name:       "Gitea",
			provider:   config.RepositoryProviderGitea,
			repository: "https://git.example.com/owner/control",
		},
		{
			name:       "Forgejo",
			provider:   config.RepositoryProviderForgejo,
			repository: "https://code.example.com/owner/control",
		},
		{
			name:       "Bitbucket",
			provider:   config.RepositoryProviderBitbucket,
			repository: "https://bitbucket.org/workspace/control",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bootstrapper, err := newRepositoryBootstrapper(
				test.provider,
				test.repository,
				"main",
				"test-token",
				&http.Client{},
			)
			if err != nil {
				t.Fatalf("newRepositoryBootstrapper() error = %v", err)
			}

			if bootstrapper == nil {
				t.Fatal("newRepositoryBootstrapper() returned nil")
			}
		})
	}
}

func TestNewRepositoryBootstrapperRejectsInvalidRepository(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		repository string
	}{
		{
			name:       "GitHub URL instead of owner/repository",
			provider:   config.RepositoryProviderGitHub,
			repository: "https://github.com/owner/repository",
		},
		{
			name:       "GitLab missing project",
			provider:   config.RepositoryProviderGitLab,
			repository: "https://gitlab.example.com/group",
		},
		{
			name:       "Gitea missing owner",
			provider:   config.RepositoryProviderGitea,
			repository: "https://git.example.com/repository",
		},
		{
			name:       "Forgejo invalid scheme",
			provider:   config.RepositoryProviderForgejo,
			repository: "ssh://code.example.com/owner/repository",
		},
		{
			name:       "Bitbucket wrong host",
			provider:   config.RepositoryProviderBitbucket,
			repository: "https://bitbucket.example.com/workspace/repository",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bootstrapper, err := newRepositoryBootstrapper(
				test.provider,
				test.repository,
				"main",
				"test-token",
				&http.Client{},
			)

			if err == nil {
				t.Fatal("expected repository validation error")
			}

			if bootstrapper != nil {
				t.Fatal("expected nil bootstrapper")
			}
		})
	}
}

func TestNewRepositoryBootstrapperRejectsMissingArguments(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		repository string
		branch     string
		token      string
	}{
		{
			name:       "missing branch",
			provider:   config.RepositoryProviderGitHub,
			repository: "owner/repository",
			token:      "token",
		},
		{
			name:       "missing token",
			provider:   config.RepositoryProviderGitHub,
			repository: "owner/repository",
			branch:     "main",
		},
		{
			name:     "missing repository",
			provider: config.RepositoryProviderGitHub,
			branch:   "main",
			token:    "token",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bootstrapper, err := newRepositoryBootstrapper(
				test.provider,
				test.repository,
				test.branch,
				test.token,
				nil,
			)

			if err == nil {
				t.Fatal("expected validation error")
			}

			if bootstrapper != nil {
				t.Fatal("expected nil bootstrapper")
			}
		})
	}
}

func TestValidateInstallRepositoryURL(t *testing.T) {
	valid := []string{
		"https://gitlab.example.com/group/project",
		"https://git.example.com/owner/project",
		"http://localhost:3000/owner/project",
		"https://bitbucket.org/workspace/project",
	}

	for _, value := range valid {
		if err := validateInstallRepositoryURL(value); err != nil {
			t.Errorf("validateInstallRepositoryURL(%q) error = %v", value, err)
		}
	}

	invalid := []string{
		"",
		"owner/project",
		" https://git.example.com/owner/project",
		"https://user:password@git.example.com/owner/project",
		"https://git.example.com/owner/project?token=secret",
		"https://git.example.com/owner/project#fragment",
		"ssh://git.example.com/owner/project",
		"https://git.example.com/owner/project with spaces",
	}

	for _, value := range invalid {
		if err := validateInstallRepositoryURL(value); err == nil {
			t.Errorf("validateInstallRepositoryURL(%q) expected error", value)
		}
	}
}
