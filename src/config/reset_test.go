package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPrepareResetConfigFilesRetainsCurrentConnectionSources(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: production\ndb:\n  driver: postgres\n  url: ${IPGAZE_RESET_DB_URL}\n  tls:\n    ca: root.pem\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("db:\n  password: private-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPGAZE_RESET_DB_URL", "postgres://database.example/ipgaze")

	files, err := PrepareResetConfigFiles(path, "0", true)
	if err != nil {
		t.Fatalf("PrepareResetConfigFiles() error = %v", err)
	}
	if !strings.Contains(string(files.Server), "${IPGAZE_RESET_DB_URL}") {
		t.Fatalf("server config did not preserve environment reference: %s", files.Server)
	}
	var server map[string]any
	if err := yaml.Unmarshal(files.Server, &server); err != nil {
		t.Fatal(err)
	}
	if _, exists := server["server"]; !exists {
		t.Fatalf("reset server config omitted server.spec_version: %s", files.Server)
	}
	if _, exists := server["db"]; !exists {
		t.Fatalf("reset server config omitted db connection: %s", files.Server)
	}
	if strings.Contains(string(files.Server), "mode:") || strings.Contains(string(files.Server), "private-value") {
		t.Fatalf("reset server config retained non-connection or secret values: %s", files.Server)
	}
	if !strings.Contains(string(files.Secrets), "private-value") {
		t.Fatalf("reset secrets config omitted db password: %s", files.Secrets)
	}
}

func TestWriteResetConfigFilesKeepsSymlinkedConfigTargets(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	dir := t.TempDir()
	serverTarget := filepath.Join(dir, "server-target.yml")
	secretsTarget := filepath.Join(dir, "secrets-target.yml")
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	for path, contents := range map[string]string{serverTarget: "server:\n  mode: production\n", secretsTarget: "{}\n"} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(serverTarget, serverPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretsTarget, secretsPath); err != nil {
		t.Fatal(err)
	}
	files := ResetConfigFiles{Server: []byte("server:\n  spec_version: 0\n"), Secrets: []byte("{}\n")}
	if err := WriteResetConfigFiles(serverPath, files); err != nil {
		t.Fatalf("WriteResetConfigFiles() error = %v", err)
	}
	if info, err := os.Lstat(serverPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server symlink changed: info=%v err=%v", info, err)
	}
	if info, err := os.Lstat(secretsPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("secrets symlink changed: info=%v err=%v", info, err)
	}
}
