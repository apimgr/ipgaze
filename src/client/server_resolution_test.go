package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/client/setup"
)

func discoveryTestServer(t *testing.T, ok bool, name string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "data": map[string]string{"name": name}})
	}))
}

func TestResolveServerAddressChecksPriorityAndSkipsConfiguredFailure(t *testing.T) {
	wrong := discoveryTestServer(t, true, "other")
	defer wrong.Close()
	valid := discoveryTestServer(t, true, projectName)
	defer valid.Close()

	cfg := &setup.CLIConfig{}
	cfg.Server.Primary = wrong.URL
	got, tried, err := resolveServerAddress(context.Background(), "", cfg, valid.URL, map[string]string{})
	if err != nil {
		t.Fatalf("resolveServerAddress error: %v", err)
	}
	if got != valid.URL {
		t.Fatalf("resolved URL = %q, want OfficialSite fallback %q", got, valid.URL)
	}
	if len(tried) != 2 || !strings.HasPrefix(tried[0], "server.primary=") || !strings.HasPrefix(tried[1], "OfficialSite=") {
		t.Fatalf("tried candidates = %v, want server.primary then OfficialSite", tried)
	}
}

func TestResolveServerAddressExplicitFailureStopsFallback(t *testing.T) {
	wrong := discoveryTestServer(t, true, "other")
	defer wrong.Close()
	valid := discoveryTestServer(t, true, projectName)
	defer valid.Close()

	got, tried, err := resolveServerAddress(context.Background(), wrong.URL, nil, valid.URL, map[string]string{})
	if got != "" || !isExplicitServerResolutionError(err) {
		t.Fatalf("resolveServerAddress = (%q, %v), want explicit candidate failure", got, err)
	}
	if len(tried) != 1 || !strings.Contains(err.Error(), wrong.URL) {
		t.Fatalf("failure tried=%v error=%v, want only the explicit URL named", tried, err)
	}
}

func TestServerCandidatesUseEnvironmentBeforeConfig(t *testing.T) {
	cfg := &setup.CLIConfig{}
	cfg.Server.Primary = "https://configured.example"
	candidates := serverCandidates("", cfg, "https://official.example", map[string]string{
		"IPGAZE_SERVER_PRIMARY": "https://environment.example",
		"DOMAIN":                "app.example",
		"PORT":                  "8080",
	})
	if len(candidates) != 4 || candidates[0].source != "IPGAZE_SERVER_PRIMARY" || candidates[1].source != "DOMAIN/PORT" || candidates[2].source != "server.primary" || candidates[3].source != "OfficialSite" {
		t.Fatalf("candidate order = %#v", candidates)
	}
	if candidates[1].url != "https://app.example:8080" {
		t.Errorf("DOMAIN candidate = %q, want https://app.example:8080", candidates[1].url)
	}
}

func TestServerURLFromDomain(t *testing.T) {
	for _, test := range []struct {
		name, domain, port, want string
	}{
		{"default secure scheme", "example.com", "", "https://example.com"},
		{"configured secure port", "example.com", "8080", "https://example.com:8080"},
		{"HTTP port", "example.com", "80", "http://example.com:80"},
		{"HTTPS port", "example.com", "443", "https://example.com:443"},
		{"full URL", "https://example.com/base", "8443", "https://example.com/base"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := serverURLFromDomain(test.domain, test.port)
			if err != nil || got != test.want {
				t.Fatalf("serverURLFromDomain(%q, %q) = %q, %v; want %q", test.domain, test.port, got, err, test.want)
			}
		})
	}
}

func TestServerURLFromDomainRejectsInvalidPort(t *testing.T) {
	if _, err := serverURLFromDomain("example.com", "invalid"); err == nil {
		t.Fatal("invalid PORT was accepted")
	}
}

func TestServerCandidateRejectsCredentialAndQueryURLs(t *testing.T) {
	for _, value := range []string{"https://user:password@example.com", "https://example.com/?token=secret"} {
		if validServerCandidateURL(value) {
			t.Errorf("candidate URL %q was accepted", value)
		}
	}
	if got := safeServerURL("https://user:password@example.com/?token=secret"); got != "https://xxxxx@example.com/?token=xxxxx" {
		t.Errorf("safeServerURL() = %q, credentials were not masked", got)
	}
}
