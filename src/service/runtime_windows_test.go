//go:build windows

package service

import (
	"testing"

	"golang.org/x/sys/windows/svc/mgr"
)

func TestWindowsServiceConfigNeedsUpdate(t *testing.T) {
	current := mgr.Config{
		BinaryPathName:   `"C:\Program Files\apimgr\ipgaze\ipgaze.exe"`,
		DisplayName:      windowsServiceDisplayName,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: `NT SERVICE\ipgaze`,
	}
	if windowsServiceConfigNeedsUpdate(current, current) {
		t.Fatal("matching SCM configuration requested a refresh")
	}
	changed := current
	changed.BinaryPathName = `"C:\ipgaze.exe"`
	if !windowsServiceConfigNeedsUpdate(current, changed) {
		t.Fatal("different binary path did not request an SCM refresh")
	}
}

func TestWindowsServiceBinaryPathQuotesSpaces(t *testing.T) {
	got := windowsServiceBinaryPath(`C:\Program Files\apimgr\ipgaze\ipgaze.exe`)
	want := `"C:\Program Files\apimgr\ipgaze\ipgaze.exe"`
	if got != want {
		t.Fatalf("windowsServiceBinaryPath() = %q, want %q", got, want)
	}
}
