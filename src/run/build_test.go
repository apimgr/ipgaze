package run

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/paths"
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

func TestPrepareStartupDirectoriesSecuresConfigBeforePathPeek(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	configuredDataDir := filepath.Join(root, "configured-data")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("data:\n  dir: "+configuredDataDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-paths.yml"), []byte("cache:\n  dir: "+filepath.Join(root, "configured-cache")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldConfigDir, oldDataDir := configDirFlag, dataDir
	configDirFlag, dataDir = new(string), new(string)
	*configDirFlag = configDir
	*dataDir = ""
	t.Cleanup(func() { configDirFlag, dataDir = oldConfigDir, oldDataDir })
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR", "PID_FILE"} {
		t.Setenv(name, "")
	}

	dirs, err := prepareStartupDirectories(func() (paths.Directories, error) {
		for path, wantMode := range map[string]os.FileMode{
			configPath:                               0o600,
			dropInDir:                                0o700,
			filepath.Join(dropInDir, "10-paths.yml"): 0o600,
		} {
			info, statErr := os.Stat(path)
			if statErr != nil {
				return paths.Directories{}, statErr
			}
			if got := info.Mode().Perm(); got != wantMode {
				return paths.Directories{}, fmt.Errorf("path %s mode is %04o before path peek, want %04o", path, got, wantMode)
			}
		}
		return configuredDirectories()
	})
	if err != nil {
		t.Fatalf("prepareStartupDirectories: %v", err)
	}
	if dirs.Data != configuredDataDir {
		t.Fatalf("resolved data directory = %q, want %q", dirs.Data, configuredDataDir)
	}
}

func TestConfiguredDirectoriesUsesCacheDirConfigFallback(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config")
	want := filepath.Join(root, "configured-cache")
	if err := os.MkdirAll(configPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configPath, "server.yml"), []byte("cache:\n  dir: "+want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldCache := configDirFlag, cacheDirFlag
	configDirFlag, cacheDirFlag = new(string), new(string)
	*configDirFlag = configPath
	t.Cleanup(func() { configDirFlag, cacheDirFlag = oldConfig, oldCache })
	for _, name := range []string{"CONFIG_DIR", "CACHE_DIR", "DATA_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR", "PID_FILE"} {
		t.Setenv(name, "")
	}

	dirs, err := configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories: %v", err)
	}
	if dirs.Cache != want {
		t.Fatalf("cache directory = %q, want configured cache.dir %q", dirs.Cache, want)
	}
	*cacheDirFlag = filepath.Join(root, "flag-cache")
	dirs, err = configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories with --cache: %v", err)
	}
	if dirs.Cache != *cacheDirFlag {
		t.Fatalf("--cache directory = %q, want %q", dirs.Cache, *cacheDirFlag)
	}
	*cacheDirFlag = ""
	t.Setenv("CACHE_DIR", filepath.Join(root, "env-cache"))
	dirs, err = configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories with CACHE_DIR: %v", err)
	}
	if dirs.Cache != os.Getenv("CACHE_DIR") {
		t.Fatalf("CACHE_DIR directory = %q, want %q", dirs.Cache, os.Getenv("CACHE_DIR"))
	}
}

func TestConfiguredDirectoriesUsesDataAndLogDirConfigFallback(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config")
	dataPath := filepath.Join(root, "configured-data")
	logPath := filepath.Join(root, "configured-log")
	if err := os.MkdirAll(configPath, 0o700); err != nil {
		t.Fatal(err)
	}
	configContent := "data:\n  dir: " + dataPath + "\nlogging:\n  dir: " + logPath + "\n"
	if err := os.WriteFile(filepath.Join(configPath, "server.yml"), []byte(configContent), 0o600); err != nil {
		t.Fatal(err)
	}
	flagRefs := []**string{&configDirFlag, &dataDir, &logDirFlag, &cacheDirFlag, &backupDirFlag, &pidFileFlag}
	oldPointers := make([]*string, len(flagRefs))
	for index, ref := range flagRefs {
		oldPointers[index] = *ref
		*ref = new(string)
	}
	*configDirFlag = configPath
	t.Cleanup(func() {
		for index, ref := range flagRefs {
			*ref = oldPointers[index]
		}
	})
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR", "CACHE_DIR", "BACKUP_DIR", "DATABASE_DIR", "PID_FILE"} {
		t.Setenv(name, "")
	}

	dirs, err := configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories: %v", err)
	}
	if dirs.Data != dataPath || dirs.Logs != logPath {
		t.Fatalf("configured paths = data %q, log %q; want %q, %q", dirs.Data, dirs.Logs, dataPath, logPath)
	}
	*dataDir = filepath.Join(root, "flag-data")
	*logDirFlag = filepath.Join(root, "flag-log")
	dirs, err = configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories with flags: %v", err)
	}
	if dirs.Data != *dataDir || dirs.Logs != *logDirFlag {
		t.Fatalf("flag paths = data %q, log %q", dirs.Data, dirs.Logs)
	}
	*dataDir, *logDirFlag = "", ""
	t.Setenv("DATA_DIR", filepath.Join(root, "env-data"))
	t.Setenv("LOG_DIR", filepath.Join(root, "env-log"))
	dirs, err = configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories with environment: %v", err)
	}
	if dirs.Data != os.Getenv("DATA_DIR") || dirs.Logs != os.Getenv("LOG_DIR") {
		t.Fatalf("environment paths = data %q, log %q", dirs.Data, dirs.Logs)
	}
}

func TestConfiguredDirectoriesUsesBackupDirConfigFallbackAndPrecedence(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config")
	want := filepath.Join(root, "configured-backup")
	if err := os.MkdirAll(configPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configPath, "server.yml"), []byte("backup:\n  dir: "+want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldRefs := []**string{&configDirFlag, &backupDirFlag, &dataDir, &logDirFlag, &cacheDirFlag, &pidFileFlag}
	oldValues := make([]*string, len(oldRefs))
	for index, ref := range oldRefs {
		oldValues[index] = *ref
		*ref = new(string)
	}
	*configDirFlag = configPath
	t.Cleanup(func() {
		for index, ref := range oldRefs {
			*ref = oldValues[index]
		}
	})
	for _, name := range []string{"CONFIG_DIR", "BACKUP_DIR", "DATA_DIR", "LOG_DIR", "CACHE_DIR", "DATABASE_DIR", "PID_FILE"} {
		t.Setenv(name, "")
	}

	dirs, err := configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories: %v", err)
	}
	if dirs.Backup != want {
		t.Fatalf("backup directory = %q, want configured backup.dir %q", dirs.Backup, want)
	}
	*backupDirFlag = filepath.Join(root, "flag-backup")
	dirs, err = configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories with --backup: %v", err)
	}
	if dirs.Backup != *backupDirFlag {
		t.Fatalf("--backup directory = %q, want %q", dirs.Backup, *backupDirFlag)
	}
	*backupDirFlag = ""
	t.Setenv("BACKUP_DIR", filepath.Join(root, "env-backup"))
	dirs, err = configuredDirectories()
	if err != nil {
		t.Fatalf("configuredDirectories with BACKUP_DIR: %v", err)
	}
	if dirs.Backup != os.Getenv("BACKUP_DIR") {
		t.Fatalf("BACKUP_DIR directory = %q, want %q", dirs.Backup, os.Getenv("BACKUP_DIR"))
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

func TestCacheDirectoryOverridesShadowConfiguredValue(t *testing.T) {
	oldCache := cacheDirFlag
	cacheDirFlag = new(string)
	t.Cleanup(func() { cacheDirFlag = oldCache })
	t.Setenv("CACHE_DIR", "")
	*cacheDirFlag = "/flag/cache"
	if !containsConfigPath(shadowedConfigPathsForFlags(map[string]bool{"cache": true}), "cache.dir") {
		t.Fatal("--cache did not shadow cache.dir")
	}
	*cacheDirFlag = ""
	t.Setenv("CACHE_DIR", "/env/cache")
	if !containsConfigPath(shadowedConfigPaths(), "cache.dir") {
		t.Fatal("CACHE_DIR did not shadow cache.dir")
	}
}

func TestDataAndLogDirectoryOverridesShadowConfiguredValues(t *testing.T) {
	oldData, oldLog := dataDir, logDirFlag
	dataDir, logDirFlag = new(string), new(string)
	t.Cleanup(func() { dataDir, logDirFlag = oldData, oldLog })
	t.Setenv("DATA_DIR", "")
	t.Setenv("LOG_DIR", "")
	*dataDir, *logDirFlag = "/flag/data", "/flag/log"
	shadowed := shadowedConfigPathsForFlags(map[string]bool{"data": true, "log": true})
	if !containsConfigPath(shadowed, "data.dir") || !containsConfigPath(shadowed, "logging.dir") {
		t.Fatal("directory flags did not shadow data.dir and logging.dir")
	}
	*dataDir, *logDirFlag = "", ""
	t.Setenv("DATA_DIR", "/env/data")
	t.Setenv("LOG_DIR", "/env/log")
	shadowed = shadowedConfigPaths()
	if !containsConfigPath(shadowed, "data.dir") || !containsConfigPath(shadowed, "logging.dir") {
		t.Fatal("directory environment variables did not shadow data.dir and logging.dir")
	}
}

func TestBackupDirectoryOverridesShadowConfiguredValue(t *testing.T) {
	oldBackup := backupDirFlag
	backupDirFlag = new(string)
	t.Cleanup(func() { backupDirFlag = oldBackup })
	t.Setenv("BACKUP_DIR", "")
	*backupDirFlag = "/flag/backup"
	if !containsConfigPath(shadowedConfigPathsForFlags(map[string]bool{"backup": true}), "backup.dir") {
		t.Fatal("--backup did not shadow backup.dir")
	}
	*backupDirFlag = ""
	t.Setenv("BACKUP_DIR", "/env/backup")
	if !containsConfigPath(shadowedConfigPaths(), "backup.dir") {
		t.Fatal("BACKUP_DIR did not shadow backup.dir")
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
	if containsConfigPath(shadowedConfigPathsForFlags(map[string]bool{"baseurl": true}), "server.base_path") {
		t.Fatal("invalid --baseurl shadowed the configured server.base_path fallback")
	}
	*baseurlFlag = "/nested"
	if !containsConfigPath(shadowedConfigPathsForFlags(map[string]bool{"baseurl": true}), "server.base_path") {
		t.Fatal("valid --baseurl did not shadow server.base_path")
	}
}

func TestApplyBaseURLOverrideUsesValidatedRuntimeValue(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.BasePath = "/configured"
	applyBaseURLOverride(cfg, true, "/runtime")
	if cfg.Server.BasePath != "/runtime" {
		t.Fatalf("effective server.base_path = %q, want /runtime", cfg.Server.BasePath)
	}

	applyBaseURLOverride(cfg, false, "/ignored")
	if cfg.Server.BasePath != "/runtime" {
		t.Fatalf("implicit baseurl flag changed server.base_path to %q", cfg.Server.BasePath)
	}
	applyBaseURLOverride(cfg, true, "/../invalid")
	if cfg.Server.BasePath != "/runtime" {
		t.Fatalf("invalid baseurl flag changed server.base_path to %q", cfg.Server.BasePath)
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
