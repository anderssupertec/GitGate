package github

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateRepositoryWriteAccess(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		response   string
		wantError  string
	}{
		{
			name:       "write access granted",
			statusCode: http.StatusOK,
			response: `{
				"full_name":"test-owner/test-repo",
				"archived":false,
				"permissions":{
					"pull":true,
					"push":true,
					"admin":false
				}
			}`,
		},
		{
			name:       "read only access",
			statusCode: http.StatusOK,
			response: `{
				"full_name":"test-owner/test-repo",
				"archived":false,
				"permissions":{
					"pull":true,
					"push":false,
					"admin":false
				}
			}`,
			wantError: "does not have write access",
		},
		{
			name:       "permissions missing",
			statusCode: http.StatusOK,
			response: `{
				"full_name":"test-owner/test-repo",
				"archived":false
			}`,
			wantError: "cannot verify write access",
		},
		{
			name:       "push permission missing",
			statusCode: http.StatusOK,
			response: `{
				"full_name":"test-owner/test-repo",
				"archived":false,
				"permissions":{
					"pull":true
				}
			}`,
			wantError: "cannot verify write access",
		},
		{
			name:       "repository archived",
			statusCode: http.StatusOK,
			response: `{
				"full_name":"test-owner/test-repo",
				"archived":true,
				"permissions":{
					"pull":true,
					"push":true
				}
			}`,
			wantError: "repository is archived",
		},
		{
			name:       "wrong repository",
			statusCode: http.StatusOK,
			response: `{
				"full_name":"another-owner/another-repo",
				"archived":false,
				"permissions":{
					"pull":true,
					"push":true
				}
			}`,
			wantError: "expected",
		},
		{
			name:       "unauthorized",
			statusCode: http.StatusUnauthorized,
			response:   `{"message":"Bad credentials"}`,
			wantError:  "HTTP 401",
		},
		{
			name:       "repository not found",
			statusCode: http.StatusNotFound,
			response:   `{"message":"Not Found"}`,
			wantError:  "HTTP 404",
		},
		{
			name:       "forbidden",
			statusCode: http.StatusForbidden,
			response:   `{"message":"Resource not accessible by personal access token"}`,
			wantError:  "HTTP 403",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet {
						t.Errorf(
							"method = %q, want GET",
							r.Method,
						)
					}

					if r.URL.Path != "/repos/test-owner/test-repo" {
						t.Errorf(
							"path = %q, want /repos/test-owner/test-repo",
							r.URL.Path,
						)
					}

					if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
						t.Errorf("unexpected Authorization header: %q", got)
					}

					if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
						t.Errorf("unexpected Accept header: %q", got)
					}

					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(test.statusCode)
					_, _ = fmt.Fprint(w, test.response)
				},
			))
			defer server.Close()

			client := newTestHTTPClient(server)

			err := client.ValidateRepositoryWriteAccess(
				context.Background(),
			)

			if test.wantError == "" {
				if err != nil {
					t.Fatalf(
						"ValidateRepositoryWriteAccess() error = %v",
						err,
					)
				}
				return
			}

			if err == nil {
				t.Fatal("expected an error")
			}

			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf(
					"error = %q, want it to contain %q",
					err,
					test.wantError,
				)
			}
		})
	}
}

func TestValidateRepositoryWriteAccessRejectsInvalidClient(t *testing.T) {
	tests := []struct {
		name   string
		client *HTTPClient
	}{
		{
			name:   "nil client",
			client: nil,
		},
		{
			name: "missing HTTP client",
			client: &HTTPClient{
				owner:      "test-owner",
				repository: "test-repo",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.client.ValidateRepositoryWriteAccess(
				context.Background(),
			)

			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestValidateRepositoryWriteAccessRejectsNilContext(t *testing.T) {
	client := &HTTPClient{
		owner:      "test-owner",
		repository: "test-repo",
		httpClient: http.DefaultClient,
	}

	if err := client.ValidateRepositoryWriteAccess(nil); err == nil {
		t.Fatal("expected an error for nil context")
	}
}
