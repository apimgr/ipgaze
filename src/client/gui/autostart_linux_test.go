//go:build gui && linux

package gui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxAutostartEntryCreatesDetectsAndRemoves(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := linuxAutostartPath(home)
	if AutostartEnabled() {
		t.Fatal("temporary home unexpectedly has an autostart entry")
	}
	if err := SetAutostartEnabled(true); err != nil {
		t.Fatalf("SetAutostartEnabled(true): %v", err)
	}
	if !AutostartEnabled() {
		t.Fatal("autostart entry was not detected after creation")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read autostart entry: %v", err)
	}
	executable, err := absoluteExecutable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Exec="+desktopExec(executable)+"\n") || !strings.Contains(string(data), "Terminal=false\n") {
		t.Fatalf("autostart entry does not launch the absolute executable without a terminal:\n%s", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("autostart entry mode = %04o, want 0600", got)
	}
	if err := SetAutostartEnabled(false); err != nil {
		t.Fatalf("SetAutostartEnabled(false): %v", err)
	}
	if AutostartEnabled() {
		t.Fatal("autostart entry remains enabled after removal")
	}
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		t.Fatalf("autostart directory should remain after removing only the entry: %v", err)
	}
}

func TestLinuxAutostartExecQuotesSpacesAndBackslashes(t *testing.T) {
	if got, want := desktopExec(`/home/user name/bin/ipgaze-cli`), `"/home/user name/bin/ipgaze-cli"`; got != want {
		t.Fatalf("desktopExec() = %q, want %q", got, want)
	}
	if got, want := desktopExec(`/home/user\name/bin/ipgaze-cli`), `"/home/user\\name/bin/ipgaze-cli"`; got != want {
		t.Fatalf("desktopExec() with backslash = %q, want %q", got, want)
	}
}
