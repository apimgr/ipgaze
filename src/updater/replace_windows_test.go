//go:build windows

package updater

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsServiceExecutable(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "quoted path with arguments", path: `"C:\Program Files\ipgaze\ipgaze.exe" --service`, want: `C:\Program Files\ipgaze\ipgaze.exe`},
		{name: "unquoted path", path: `C:\ipgaze\ipgaze.exe --service`, want: `C:\ipgaze\ipgaze.exe`},
		{name: "empty path", path: "", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := windowsServiceExecutable(test.path); got != test.want {
				t.Fatalf("windowsServiceExecutable(%q) = %q, want %q", test.path, got, test.want)
			}
		})
	}
}

func TestWindowsPathOwnerChecksTargetTypeAndDescriptor(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "ipgaze.exe")
	if err := os.WriteFile(path, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileOwner, isDirectory, fileSecurity, err := windowsPathOwner(path, false)
	if err != nil {
		t.Fatalf("inspect executable path: %v", err)
	}
	if fileOwner == nil || isDirectory || fileSecurity == nil {
		t.Fatalf("executable inspection = owner %v, directory %t, security %v", fileOwner, isDirectory, fileSecurity)
	}
	directoryOwner, isDirectory, directorySecurity, err := windowsPathOwner(directory, true)
	if err != nil {
		t.Fatalf("inspect directory path: %v", err)
	}
	if directoryOwner == nil || !isDirectory || directorySecurity == nil {
		t.Fatalf("directory inspection = owner %v, directory %t, security %v", directoryOwner, isDirectory, directorySecurity)
	}
}

func TestWindowsOwnerIsProtected(t *testing.T) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	other, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		owner    *windows.SID
		user     *windows.SID
		elevated bool
		want     bool
	}{
		{name: "administrators", owner: admins, want: true},
		{name: "system", owner: system, want: true},
		{name: "world", owner: other},
		{name: "elevated administrator account", owner: other, user: other, elevated: true, want: true},
		{name: "non-elevated owner", owner: other, user: other},
		{name: "nil"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := windowsOwnerIsProtected(test.owner, admins, system, test.user, test.elevated); got != test.want {
				t.Fatalf("windowsOwnerIsProtected() = %t, want %t", got, test.want)
			}
		})
	}
}
