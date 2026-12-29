//go:build gui && darwin

package gui

import (
	"os"
	"strings"
	"testing"
)

func TestDarwinAutostartEntryCreatesDetectsAndRemoves(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := darwinAutostartPath(home)
	if AutostartEnabled() {
		t.Fatal("temporary home unexpectedly has a LaunchAgent")
	}
	if err := SetAutostartEnabled(true); err != nil {
		t.Fatalf("SetAutostartEnabled(true): %v", err)
	}
	if !AutostartEnabled() {
		t.Fatal("LaunchAgent was not detected after creation")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read LaunchAgent: %v", err)
	}
	executable, err := absoluteExecutable()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"apimgr.ipgaze-cli", "<string>" + executable + "</string>", "<key>RunAtLoad</key><true/>"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("LaunchAgent missing %q:\n%s", want, data)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("LaunchAgent mode = %04o, want 0600", got)
	}
	if err := SetAutostartEnabled(false); err != nil {
		t.Fatalf("SetAutostartEnabled(false): %v", err)
	}
	if AutostartEnabled() {
		t.Fatal("LaunchAgent remains enabled after removal")
	}
}
