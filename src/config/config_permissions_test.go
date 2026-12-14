package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSecureConfigPermissionsRejectsUnfixableGroupOrOtherAccess(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, string)
	}{
		{
			name: "server file",
			setup: func(t *testing.T, configPath string) {
				writePermissionTestFile(t, configPath, 0o644)
			},
		},
		{
			name: "secrets file",
			setup: func(t *testing.T, configPath string) {
				writePermissionTestFile(t, filepath.Join(filepath.Dir(configPath), "secrets.yml"), 0o644)
			},
		},
		{
			name: "drop-in directory",
			setup: func(t *testing.T, configPath string) {
				dropinDir := filepath.Join(filepath.Dir(configPath), "server.d")
				if err := os.Mkdir(dropinDir, 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "drop-in file",
			setup: func(t *testing.T, configPath string) {
				dropinDir := filepath.Join(filepath.Dir(configPath), "server.d")
				if err := os.Mkdir(dropinDir, 0o700); err != nil {
					t.Fatal(err)
				}
				writePermissionTestFile(t, filepath.Join(dropinDir, "10-test.yml"), 0o644)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "server.yml")
			test.setup(t, configPath)
			previousChmod := chmodConfigPath
			chmodConfigPath = func(string, os.FileMode) error { return errors.New("read-only mount") }
			t.Cleanup(func() { chmodConfigPath = previousChmod })

			if err := secureConfigPermissions(configPath); err == nil {
				t.Fatal("secureConfigPermissions accepted an unfixable path accessible to group or others")
			} else if !strings.Contains(err.Error(), "mode") {
				t.Fatalf("error %q does not identify the unsafe mode", err)
			}
		})
	}
}

func TestSecureConfigPermissionsAllowsUnfixableOwnerOnlyReadMode(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	writePermissionTestFile(t, configPath, 0o400)
	previousChmod := chmodConfigPath
	chmodConfigPath = func(string, os.FileMode) error { return errors.New("read-only mount") }
	t.Cleanup(func() { chmodConfigPath = previousChmod })

	if err := secureConfigPermissions(configPath); err != nil {
		t.Fatalf("secureConfigPermissions rejected an owner-only read-only file: %v", err)
	}
}

func TestReloadConfigRejectsUnfixableGroupOrOtherAccess(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	writePermissionTestFile(t, configPath, 0o600)
	if _, err := loadInitialConfigFromFile(configPath, nil, ""); err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	writePermissionTestFile(t, configPath, 0o644)
	previousChmod := chmodConfigPath
	chmodConfigPath = func(string, os.FileMode) error { return errors.New("read-only mount") }
	t.Cleanup(func() { chmodConfigPath = previousChmod })

	if err := reloadConfigFromFile(); err == nil {
		t.Fatal("reloadConfigFromFile accepted a private config file accessible to group or others")
	} else if !strings.Contains(err.Error(), "mode") {
		t.Fatalf("error %q does not identify the unsafe mode", err)
	}
}

func TestCanonicalDebugConfigUsesTopLevelSection(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Debug.LogBodies = true
	cfg.Server.Debug.MaxBodyLogSize = "20KB"
	generated := generateConfigYAML(cfg)
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(generated), &document); err != nil {
		t.Fatalf("parse generated YAML: %v", err)
	}
	root := document.Content[0]
	if findConfigNode(root, "debug.log_bodies") == nil || findConfigNode(root, "debug.max_body_log_size") == nil {
		t.Fatal("generated YAML omitted top-level debug settings")
	}
	if findConfigNode(root, "server.debug") != nil {
		t.Fatal("generated YAML nested canonical debug settings under server")
	}

	var loaded AppConfig
	if err := yaml.Unmarshal([]byte(generated), &loaded); err != nil {
		t.Fatalf("decode generated YAML: %v", err)
	}
	if !loaded.Server.Debug.LogBodies || loaded.Server.Debug.MaxBodyLogSize != "20KB" {
		t.Fatalf("loaded debug config = %+v, want top-level debug values", loaded.Server.Debug)
	}
}

func writePermissionTestFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("server: {}\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
