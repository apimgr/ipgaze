package run

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestConfiguredDirectoriesResolveAppLinksBeforeStartup(t *testing.T) {
	root := t.TempDir()
	targets := map[string]string{}
	for _, name := range []string{"config", "data", "cache", "logs", "database", "backup", "pid"} {
		target := filepath.Join(root, "external", name)
		if name == "pid" {
			target = filepath.Join(root, "external", "pid", "ipgaze.pid")
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		targets[name] = target
	}
	links := map[string]string{}
	for name, target := range targets {
		link := filepath.Join(root, name+"-link")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("create %s symlink: %v", name, err)
		}
		links[name] = link
	}

	flagRefs := []**string{&configDirFlag, &dataDir, &cacheDirFlag, &logDirFlag, &backupDirFlag, &pidFileFlag}
	oldPointers := make([]*string, len(flagRefs))
	oldValues := make([]string, len(flagRefs))
	for index, ref := range flagRefs {
		oldPointers[index] = *ref
		if *ref == nil {
			*ref = new(string)
		}
		oldValues[index] = **ref
		**ref = ""
	}
	t.Cleanup(func() {
		for index, ref := range flagRefs {
			if oldPointers[index] != nil {
				*oldPointers[index] = oldValues[index]
			}
			*ref = oldPointers[index]
		}
	})
	*configDirFlag = links["config"]
	*dataDir = links["data"]
	*cacheDirFlag = links["cache"]
	*logDirFlag = links["logs"]
	*backupDirFlag = links["backup"]
	*pidFileFlag = links["pid"]
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "PID_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("DATABASE_DIR", links["database"])

	dirs, err := configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories() error = %v", err)
	}
	want := map[string]string{
		"config":   targets["config"],
		"data":     targets["data"],
		"cache":    targets["cache"],
		"logs":     targets["logs"],
		"database": targets["database"],
		"backup":   targets["backup"],
		"pid":      targets["pid"],
		"ssl":      filepath.Join(targets["config"], "ssl"),
		"security": filepath.Join(targets["data"], "security"),
	}
	got := map[string]string{
		"config": dirs.Config, "data": dirs.Data, "cache": dirs.Cache,
		"logs": dirs.Logs, "database": dirs.DB, "backup": dirs.Backup,
		"pid": dirs.PID, "ssl": dirs.SSL, "security": dirs.Security,
	}
	for name, expected := range want {
		if got[name] != expected {
			t.Errorf("resolved %s path = %q, want %q", name, got[name], expected)
		}
	}
	for name, link := range links {
		info, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s app path was replaced instead of preserved", name)
		}
	}
}

func TestShadowedConfigPathsIncludesEnvironmentAndCLIValues(t *testing.T) {
	oldPort := port
	port = new(string)
	t.Cleanup(func() { port = oldPort })

	t.Setenv("PORT", "8080")
	if !containsConfigPath(shadowedConfigPaths(), "server.port") {
		t.Fatal("PORT did not shadow server.port")
	}
	t.Setenv("PORT", "")
	*port = "8081"
	if !containsConfigPath(shadowedConfigPaths(), "server.port") {
		t.Fatal("--port did not shadow server.port")
	}
}

func TestExplicitFalseDaemonFlagShadowsConfig(t *testing.T) {
	paths := shadowedConfigPathsForFlags(map[string]bool{"daemon": true})
	if !containsConfigPath(paths, "server.daemonize") {
		t.Fatal("explicit --daemon=false did not shadow server.daemonize")
	}
}

func TestInvalidBaseURLFlagKeepsConfigFallback(t *testing.T) {
	oldBaseURL := baseurlFlag
	baseurlFlag = new(string)
	t.Cleanup(func() { baseurlFlag = oldBaseURL })

	*baseurlFlag = "/../invalid"
	if containsConfigPath(shadowedConfigPathsForFlags(map[string]bool{"baseurl": true}), "server.baseurl") {
		t.Fatal("invalid --baseurl shadowed the configured server.baseurl fallback")
	}
	*baseurlFlag = "/nested"
	if !containsConfigPath(shadowedConfigPathsForFlags(map[string]bool{"baseurl": true}), "server.baseurl") {
		t.Fatal("valid --baseurl did not shadow server.baseurl")
	}
}

func TestApplyBaseURLOverrideUsesValidatedRuntimeValue(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.BaseURL = "/configured"
	applyBaseURLOverride(cfg, true, "/runtime")
	if cfg.Server.BaseURL != "/runtime" {
		t.Fatalf("effective server.baseurl = %q, want /runtime", cfg.Server.BaseURL)
	}

	applyBaseURLOverride(cfg, false, "/ignored")
	if cfg.Server.BaseURL != "/runtime" {
		t.Fatalf("implicit baseurl flag changed server.baseurl to %q", cfg.Server.BaseURL)
	}
	applyBaseURLOverride(cfg, true, "/../invalid")
	if cfg.Server.BaseURL != "/runtime" {
		t.Fatalf("invalid baseurl flag changed server.baseurl to %q", cfg.Server.BaseURL)
	}
}

func containsConfigPath(paths []string, expected string) bool {
	for _, path := range paths {
		if path == expected {
			return true
		}
	}
	return false
}
