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

func TestHTTPClientDoesNotForwardTokenToRedirectedHost(t *testing.T) {
	const secretToken = "test-secret-token"

	sourceAuthorization := make(chan string, 1)
	destinationAuthorization := make(chan string, 1)

	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationAuthorization <- r.Header.Get("Authorization")

		w.Header().Set("Content-Type", "application/json")

		response := contentsResponse{
			Type:     "file",
			Encoding: "base64",
			Content:  base64.StdEncoding.EncodeToString([]byte("servers: {}")),
		}

		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode destination response: %v", err)
		}
	}))
	defer destination.Close()

	// Use localhost instead of 127.0.0.1 to simulate a different hostname.
	destinationURL := strings.Replace(
		destination.URL,
		"127.0.0.1",
		"localhost",
		1,
	)

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceAuthorization <- r.Header.Get("Authorization")
		http.Redirect(w, r, destinationURL, http.StatusFound)
	}))
	defer source.Close()

	client := newTestHTTPClient(source)
	client.token = secretToken

	_, err := client.LoadServers(context.Background())
	if err != nil {
		t.Fatalf("LoadServers() error = %v", err)
	}

	if got := <-sourceAuthorization; got != "Bearer "+secretToken {
		t.Fatalf("source Authorization = %q, want Bearer token", got)
	}

	if got := <-destinationAuthorization; got != "" {
		t.Fatalf("redirected request Authorization = %q, want empty", got)
	}
}
