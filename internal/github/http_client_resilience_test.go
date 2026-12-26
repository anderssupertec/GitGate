package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPClientRequestCanBeCancelled(t *testing.T) {
	entered := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		_, err := client.LoadServers(ctx)
		done <- err
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP request did not reach the server")
	}

	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancellation error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP request did not stop after cancellation")
	}
}

func TestHTTPClientRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(
			w,
			`{"type":"file","encoding":"base64","content":"%s"}`,
			strings.Repeat("A", maxResponseSize),
		)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected oversized response error")
	}

	if !strings.Contains(err.Error(), "exceeds the size limit") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHTTPClientRejectsInvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"type":`))
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected JSON decoding error")
	}

	if !strings.Contains(err.Error(), "decode GitHub Contents API response") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHTTPClientRejectsUnsupportedContentType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"type":"dir","encoding":"base64","content":""}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected unsupported content type error")
	}

	if !strings.Contains(err.Error(), "is not a file") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHTTPClientRejectsUnsupportedEncoding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"type":"file","encoding":"none","content":""}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected unsupported encoding error")
	}

	if !strings.Contains(err.Error(), "unsupported GitHub file encoding") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHTTPClientRejectsInvalidBase64(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"type":"file","encoding":"base64","content":"%%%invalid%%%"}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected Base64 decoding error")
	}

	if !strings.Contains(err.Error(), "decode GitHub file content") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHTTPClientDoesNotExposeTokenInAPIError(t *testing.T) {
	const secretToken = "ghp-test-secret-token"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"message":"Bad credentials"}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)
	client.token = secretToken

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected API error")
	}

	if strings.Contains(err.Error(), secretToken) {
		t.Fatal("error message exposes GitHub token")
	}
}

func TestHTTPClientAcceptsMaximumResponseBoundary(t *testing.T) {
	content := []byte("servers: {}")

	encoded := base64.StdEncoding.EncodeToString(content)
	response := fmt.Sprintf(
		`{"type":"file","encoding":"base64","content":"%s"}`,
		encoded,
	)

	if len(response) > maxResponseSize {
		t.Fatal("test response unexpectedly exceeds size limit")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, response)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err != nil {
		t.Fatalf("LoadServers() error = %v", err)
	}
}

func TestHTTPClientRejectsMissingContentField(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"type":"file","encoding":"base64"}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected missing content error")
	}

	if !strings.Contains(err.Error(), "missing content") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHTTPClientAcceptsEmptyContent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"type":"file","encoding":"base64","content":""}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.loadFile(context.Background(), "inventory.yaml")
	if err != nil {
		t.Fatalf("loadFile() error = %v, want nil", err)
	}
}
