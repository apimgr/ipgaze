//go:build gui && windows

package gui

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const windowsRunKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const windowsRunValue = "ipgaze-cli"

func AutostartSupported() bool { return true }

func AutostartEnabled() bool {
	return windowsAutostartEnabled(registry.CURRENT_USER, windowsRunKey, windowsRunValue)
}

func windowsAutostartEnabled(root registry.Key, keyPath, valueName string) bool {
	key, err := registry.OpenKey(root, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	_, _, err = key.GetStringValue(valueName)
	return err == nil
}

func windowsRunCommand(executable string) string {
	return `"` + strings.ReplaceAll(executable, `"`, `\"`) + `"`
}

func SetAutostartEnabled(enabled bool) error {
	return setWindowsAutostart(registry.CURRENT_USER, windowsRunKey, windowsRunValue, enabled)
}

func setWindowsAutostart(root registry.Key, keyPath, valueName string, enabled bool) error {
	if !enabled {
		key, err := registry.OpenKey(root, keyPath, registry.SET_VALUE)
		if err == registry.ErrNotExist {
			return nil
		}
		if err != nil {
			return fmt.Errorf("open current-user Run key: %w", err)
		}
		defer key.Close()
		if err := key.DeleteValue(valueName); err != nil && err != registry.ErrNotExist {
			return fmt.Errorf("remove current-user Run value: %w", err)
		}
		return nil
	}
	executable, err := absoluteExecutable()
	if err != nil {
		return err
	}
	key, _, err := registry.CreateKey(root, keyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("create current-user Run key: %w", err)
	}
	defer key.Close()
	if err := key.SetStringValue(valueName, windowsRunCommand(executable)); err != nil {
		return fmt.Errorf("write current-user Run value: %w", err)
	}
	return nil
}
