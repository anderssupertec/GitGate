package main

import (
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/config"
)

func TestValidateRepositoryProvider(t *testing.T) {
	tests := []struct {
		provider string
		wantErr  string
	}{
		{
			provider: config.RepositoryProviderGitHub,
		},
		{
			provider: config.RepositoryProviderGitLab,
		},
		{
			provider: config.RepositoryProviderGitea,
		},
		{
			provider: config.RepositoryProviderForgejo,
		},
		{
			provider: config.RepositoryProviderBitbucket,
		},
		{
			provider: "unknown",
			wantErr:  "unsupported repository provider",
		},
	}

	for _, test := range tests {
		t.Run(test.provider, func(t *testing.T) {
			err := validateRepositoryProvider(test.provider)

			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validateRepositoryProvider() error = %v", err)
				}
				return
			}

			if err == nil {
				t.Fatal("validateRepositoryProvider() error = nil")
			}

			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf(
					"error = %q, want it to contain %q",
					err,
					test.wantErr,
				)
			}
		})
	}
}

func TestNewRepositoryReaderRejectsUnknownProvider(t *testing.T) {
	cfg := config.Config{
		RepositoryProvider: "unknown",
	}

	reader, err := newRepositoryReader(cfg, nil)

	if reader != nil {
		t.Fatal("newRepositoryReader() returned a reader for an unknown provider")
	}

	if err == nil {
		t.Fatal("newRepositoryReader() error = nil")
	}

	if !strings.Contains(err.Error(), "unsupported repository provider") {
		t.Fatalf("error = %q, want unsupported provider error", err)
	}
}
