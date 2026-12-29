//go:build gui && darwin

package gui

import (
	"fmt"
	"os"
	"path/filepath"
)

func darwinAutostartPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", "apimgr.ipgaze-cli.plist")
}

func AutostartSupported() bool { return true }

func AutostartEnabled() bool {
	home, err := os.UserHomeDir()
	return err == nil && userEntryExists(darwinAutostartPath(home))
}

func SetAutostartEnabled(enabled bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("locate user home directory: %w", err)
	}
	path := darwinAutostartPath(home)
	if !enabled {
		return removeUserEntry(path)
	}
	executable, err := absoluteExecutable()
	if err != nil {
		return err
	}
	return writeUserEntry(path, launchAgentPlist(executable), 0o600)
}
