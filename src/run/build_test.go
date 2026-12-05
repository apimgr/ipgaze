package run

import (
	"os"
	"path/filepath"
	"testing"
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
