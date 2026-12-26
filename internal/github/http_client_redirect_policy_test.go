package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewHTTPClientRejectsRedirects(t *testing.T) {
	redirectTarget := make(chan struct{}, 1)

	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTarget <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer source.Close()

	client, err := NewHTTPClient(
		"test-owner/test-repo",
		"test-token",
		source.Client(),
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	client.baseURL = source.URL

	_, err = client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected redirect to be rejected")
	}

	if !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("error = %v, want HTTP 302", err)
	}

	select {
	case <-redirectTarget:
		t.Fatal("redirect destination received a request")
	default:
	}
}

func TestNewHTTPClientPreservesSuppliedClientSettings(t *testing.T) {
	customCheckRedirect := func(
		request *http.Request,
		via []*http.Request,
	) error {
		return nil
	}

	customClient := &http.Client{
		Timeout:       7 * time.Second,
		CheckRedirect: customCheckRedirect,
	}

	_, err := NewHTTPClient("owner/repo", "token", customClient)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if customClient.Timeout != 7*time.Second {
		t.Fatalf(
			"original client timeout = %v, want 7s",
			customClient.Timeout,
		)
	}

	if customClient.CheckRedirect == nil {
		t.Fatal("original client redirect policy was removed")
	}
}
