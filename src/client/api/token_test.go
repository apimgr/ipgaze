package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOwnerTokenAPIUsesDiscoveredVersionAndBearerToken(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v9"}}}`))
			return
		}
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer primary-token" {
			t.Errorf("Authorization = %q, want primary bearer token", r.Header.Get("Authorization"))
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"primary":{"id":"p","kind":"primary","scope":"global","token_masked":"own_••••x","status":"active"},"linked":[],"max_linked":25}}`))
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v9/server/preferences/tokens/abc/reveal" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"linked_token":"linked-secret"}}`))
			return
		}
		http.Error(w, "unexpected request", http.StatusNotFound)
	}))
	defer server.Close()

	client := NewAPIClient(server.URL, "primary-token", "ipgaze-cli/test", "en")
	list, err := client.ListOwnerTokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if list.Primary == nil || list.Primary.ID != "p" || list.MaxLinked != 25 {
		t.Fatalf("token list = %#v", list)
	}
	token, err := client.RevealLinkedToken(context.Background(), "abc")
	if err != nil {
		t.Fatal(err)
	}
	if token != "linked-secret" {
		t.Fatalf("revealed token = %q", token)
	}
	want := []string{"GET /api/v9/server/preferences/tokens", "POST /api/v9/server/preferences/tokens/abc/reveal"}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests = %v, want %v", seen, want)
	}
}

func TestIssueOwnerTokenDoesNotSendBearerCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v1"}}}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/server/preferences/tokens/primary" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("issue request Authorization = %q, want empty", got)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"owner_token":"own-secret"}}`))
	}))
	defer server.Close()

	token, err := NewAPIClient(server.URL, "", "ipgaze-cli/test", "en").IssueOwnerToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if token != "own-secret" {
		t.Fatalf("issued token = %q", token)
	}
}

func TestCreateLinkedTokenSendsCanonicalJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v2"}}}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/server/preferences/tokens" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var body LinkedTokenCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body.Name != "automation" || body.Scope != "read" || body.Expires != "30d" {
			t.Errorf("request = %#v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true,"data":{"id":"id","name":"automation","scope":"read","linked_token":"linked-secret","expires_at":null}}`))
	}))
	defer server.Close()

	response, err := NewAPIClient(server.URL, "primary-token", "ipgaze-cli/test", "en").CreateLinkedToken(context.Background(), LinkedTokenCreateRequest{Name: "automation", Scope: "read", Expires: "30d"})
	if err != nil {
		t.Fatal(err)
	}
	if response.ID != "id" || response.Token != "linked-secret" {
		t.Fatalf("create response = %#v", response)
	}
}
