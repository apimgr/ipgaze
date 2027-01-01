package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/client/api"
	cliout "github.com/apimgr/ipgaze/src/client/cli"
	"github.com/apimgr/ipgaze/src/client/paths"
	"github.com/apimgr/ipgaze/src/client/setup"
)

func TestRunTokenCLIIssuePersistsNewOwnerToken(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v1"}}}`))
		case "/api/v1/server/preferences/tokens/primary":
			if r.Method != http.MethodPost {
				t.Errorf("issue method = %s", r.Method)
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"owner_token":"own-issued"}}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	path := paths.ConfigFile()
	cfg := &setup.CLIConfig{}
	stdout, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = writer
	out := cliout.NewOutput("never", "en")
	out.SetPager("never")
	code := runTokenCLI(context.Background(), api.NewAPIClient(server.URL, "", "ipgaze-cli/test", "en"), out, []string{"issue"}, "en", cfg, path, "", false)
	_ = writer.Close()
	os.Stdout = oldStdout
	data, readErr := io.ReadAll(stdout)
	_ = stdout.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if code != exitSuccess {
		t.Fatalf("runTokenCLI() = %d, want %d; output %s", code, exitSuccess, data)
	}
	if cfg.Auth.Token != "own-issued" || !strings.Contains(string(data), `"saved": true`) || !strings.Contains(string(data), "own-issued") {
		t.Fatalf("issue output/config = %q / %q", data, cfg.Auth.Token)
	}
	loaded, err := setup.LoadCLIConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Auth.Token != "own-issued" {
		t.Fatalf("saved token = %q, want own-issued", loaded.Auth.Token)
	}
}

func TestRunTokenCLIIssueDoesNotReplaceConfiguredToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v1"}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"owner_token":"own-issued"}}`))
	}))
	defer server.Close()
	cfg := &setup.CLIConfig{Auth: setup.AuthConfig{Token: "own-existing"}}

	stdout, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = writer
	out := cliout.NewOutput("never", "en")
	out.SetPager("never")
	code := runTokenCLI(context.Background(), api.NewAPIClient(server.URL, "", "ipgaze-cli/test", "en"), out, []string{"issue"}, "en", cfg, filepath.Join(t.TempDir(), "cli.yml"), "", false)
	_ = writer.Close()
	os.Stdout = oldStdout
	data, readErr := io.ReadAll(stdout)
	_ = stdout.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if code != exitSuccess || cfg.Auth.Token != "own-existing" || strings.Contains(string(data), `"saved": true`) {
		t.Fatalf("issue code/config/output = %d / %q / %q", code, cfg.Auth.Token, data)
	}
}
