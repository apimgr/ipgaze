//go:build gui && linux

package gui

import (
	"fmt"
	"os"
	"path/filepath"
)

func linuxAutostartPath(home string) string {
	return filepath.Join(home, ".config", "autostart", "ipgaze-cli.desktop")
}

func linuxAutostartEntry(executable string) string {
	command := desktopExec(executable)
	return fmt.Sprintf("[Desktop Entry]\nType=Application\nName=IPGaze CLI\nExec=%s\nTryExec=%s\nTerminal=false\nX-GNOME-Autostart-enabled=true\n", command, command)
}

func AutostartSupported() bool { return true }

func AutostartEnabled() bool {
	home, err := os.UserHomeDir()
	return err == nil && userEntryExists(linuxAutostartPath(home))
}

func SetAutostartEnabled(enabled bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("locate user home directory: %w", err)
	}
	path := linuxAutostartPath(home)
	if !enabled {
		return removeUserEntry(path)
	}
	executable, err := absoluteExecutable()
	if err != nil {
		return err
	}
	return writeUserEntry(path, linuxAutostartEntry(executable), 0o600)
}
