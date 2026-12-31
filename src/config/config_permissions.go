package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/apimgr/ipgaze/src/paths"
)

var configReadOnlyWarnings sync.Map

func ensureConfigDirectory(dir string) error {
	mode := os.FileMode(0o700)
	if paths.StartedElevated() {
		mode = 0o755
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if filepath.Clean(dir) == filepath.Clean(paths.GetDirectories().Config) && paths.StartedElevated() {
		parent := filepath.Dir(dir)
		if parent != string(os.PathSeparator) {
			info, err := os.Stat(parent)
			if err != nil {
				return fmt.Errorf("inspect config parent permissions: %w", err)
			}
			if info.Mode().Perm() != 0o755 {
				if err := os.Chmod(parent, 0o755); err != nil {
					return fmt.Errorf("set config parent permissions: %w", err)
				}
			}
		}
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("inspect config directory permissions: %w", err)
	}
	if info.Mode().Perm() != mode {
		if err := os.Chmod(dir, mode); err != nil {
			if info.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("set config directory permissions: %w", err)
			}
			warnConfigReadOnlyOnce(dir, "configuration directory permissions could not be repaired; using the existing safe mode")
		}
	}
	return nil
}

func warnConfigReadOnlyOnce(path, message string) {
	if _, loaded := configReadOnlyWarnings.LoadOrStore(filepath.Clean(path), struct{}{}); !loaded {
		slog.Warn(message, "path", path)
	}
}

func ensureConfigFileDirectory(dir string) error {
	if filepath.Base(dir) != "server.d" {
		return ensureConfigDirectory(dir)
	}
	if err := ensureConfigDirectory(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create private config area directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure private config area directory: %w", err)
	}
	return nil
}
