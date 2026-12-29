//go:build gui && (linux || darwin || windows)

package gui

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
)

func absoluteExecutable() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate running executable: %w", err)
	}
	absolute, err := filepath.Abs(executable)
	if err != nil {
		return "", fmt.Errorf("resolve running executable path: %w", err)
	}
	return absolute, nil
}

func userEntryExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func writeUserEntry(path, contents string, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create autostart directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".ipgaze-cli-autostart-*")
	if err != nil {
		return fmt.Errorf("create autostart entry: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set autostart entry permissions: %w", err)
	}
	if _, err := temp.WriteString(contents); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write autostart entry: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync autostart entry: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close autostart entry: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("install autostart entry: %w", err)
	}
	return nil
}

func removeUserEntry(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove autostart entry: %w", err)
	}
	return nil
}

func desktopExec(path string) string {
	path = strings.ReplaceAll(path, `\`, `\\`)
	path = strings.ReplaceAll(path, `"`, `\"`)
	return `"` + path + `"`
}

func launchAgentPlist(executable string) string {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n<dict>\n" +
		"<key>Label</key><string>apimgr.ipgaze-cli</string>\n" +
		"<key>ProgramArguments</key><array><string>" + html.EscapeString(executable) + "</string></array>\n" +
		"<key>RunAtLoad</key><true/>\n</dict>\n</plist>\n"
}
