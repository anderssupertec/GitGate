package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateRepositoryReadAccess(t *testing.T) {
	inventory := []byte("servers: {}\n")

	tests := []struct {
		name       string
		statusCode int
		content    []byte
		wantErr    string
	}{
		{
			name:       "read access succeeds",
			statusCode: http.StatusOK,
			content:    inventory,
		},
		{
			name:       "unauthorized",
			statusCode: http.StatusUnauthorized,
			wantErr:    "HTTP 401",
		},
		{
			name:       "repository not found",
			statusCode: http.StatusNotFound,
			wantErr:    "HTTP 404",
		},
		{
			name:       "forbidden",
			statusCode: http.StatusForbidden,
			wantErr:    "HTTP 403",
		},
		{
			name:       "invalid inventory",
			statusCode: http.StatusOK,
			content:    []byte("invalid: [yaml"),
			wantErr:    "decode inventory",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet {
						t.Errorf("method = %q, want GET", r.Method)
					}

					if r.URL.Path != "/repos/test-owner/test-repo/contents/inventory.yaml" {
						t.Errorf("path = %q", r.URL.Path)
					}

					if r.Header.Get("Authorization") != "Bearer test-token" {
						t.Error("unexpected Authorization header")
					}

					if r.Header.Get("Accept") != "application/vnd.github+json" {
						t.Error("unexpected Accept header")
					}

					if test.statusCode != http.StatusOK {
						w.WriteHeader(test.statusCode)
						_, _ = w.Write([]byte(`{"message":"access denied"}`))
						return
					}

					response, err := json.Marshal(contentsResponse{
						Type:     "file",
						Encoding: "base64",
						Content:  base64.StdEncoding.EncodeToString(test.content),
					})
					if err != nil {
						t.Errorf("encode response: %v", err)
						return
					}

					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(response)
				},
			))
			defer server.Close()

			client := newTestHTTPClient(server)

			err := client.ValidateRepositoryReadAccess(context.Background())

			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateRepositoryReadAccess() error = %v", err)
				}
				return
			}

			if err == nil {
				t.Fatal("expected an error")
			}

			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %q, want substring %q", err, test.wantErr)
			}
		})
	}
}

func TestValidateRepositoryReadAccessInvalidClient(t *testing.T) {
	tests := []struct {
		name   string
		client *HTTPClient
	}{
		{
			name:   "nil client",
			client: nil,
		},
		{
			name: "nil HTTP client",
			client: &HTTPClient{
				owner:      "test-owner",
				repository: "test-repo",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.client.ValidateRepositoryReadAccess(context.Background())
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestValidateRepositoryReadAccessNilContext(t *testing.T) {
	client := &HTTPClient{
		httpClient: http.DefaultClient,
	}

	if err := client.ValidateRepositoryReadAccess(nil); err == nil {
		t.Fatal("expected an error for nil context")
	}
}
