//go:build darwin

package gui

import (
	"fmt"
	"html"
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

func launchAgentPlist(executable string) string {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n<dict>\n" +
		"<key>Label</key><string>apimgr.ipgaze-cli</string>\n" +
		"<key>ProgramArguments</key><array><string>" + html.EscapeString(executable) + "</string></array>\n" +
		"<key>RunAtLoad</key><true/>\n</dict>\n</plist>\n"
}
