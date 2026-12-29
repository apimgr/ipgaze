//go:build gui && windows

package gui

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWindowsAutostartEntryCreatesDetectsAndRemoves(t *testing.T) {
	keyPath := fmt.Sprintf(`Software\IPGazeTest\%d\Run`, os.Getpid())
	valueName := fmt.Sprintf("ipgaze-cli-%d", os.Getpid())
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, keyPath)
	})
	if windowsAutostartEnabled(registry.CURRENT_USER, keyPath, valueName) {
		t.Fatal("temporary Run key unexpectedly has an entry")
	}
	if err := setWindowsAutostart(registry.CURRENT_USER, keyPath, valueName, true); err != nil {
		t.Fatalf("setWindowsAutostart(true): %v", err)
	}
	if !windowsAutostartEnabled(registry.CURRENT_USER, keyPath, valueName) {
		t.Fatal("Run value was not detected after creation")
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := key.GetStringValue(valueName)
	_ = key.Close()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := absoluteExecutable()
	if err != nil {
		t.Fatal(err)
	}
	if want := windowsRunCommand(executable); got != want {
		t.Fatalf("Run value = %q, want quoted absolute executable %q", got, want)
	}
	if err := setWindowsAutostart(registry.CURRENT_USER, keyPath, valueName, false); err != nil {
		t.Fatalf("setWindowsAutostart(false): %v", err)
	}
	if windowsAutostartEnabled(registry.CURRENT_USER, keyPath, valueName) {
		t.Fatal("Run value remains enabled after removal")
	}
}

func TestWindowsRunCommandQuotesExecutablePath(t *testing.T) {
	got := windowsRunCommand(`C:\Program Files\IPGaze\ipgaze-cli.exe`)
	if want := `"C:\Program Files\IPGaze\ipgaze-cli.exe"`; got != want {
		t.Fatalf("windowsRunCommand() = %q, want %q", got, want)
	}
}
