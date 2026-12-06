//go:build windows

package paths

import (
	"reflect"
	"testing"
)

func TestWindowsPrivateACLArgsReplaceExistingEntries(t *testing.T) {
	want := []string{
		`C:\ProgramData\apimgr\ipgaze\server.yml`,
		"/reset",
		"/inheritance:r",
		"/grant:r",
		`NT SERVICE\ipgaze:F`,
		`NT AUTHORITY\SYSTEM:F`,
		`BUILTIN\Administrators:F`,
	}
	if got := windowsPrivateACLArgs(want[0], false); !reflect.DeepEqual(got, want) {
		t.Fatalf("windowsPrivateACLArgs(file) = %#v, want %#v", got, want)
	}
}

func TestWindowsPrivateDirectoryACLInheritsForChildren(t *testing.T) {
	got := windowsPrivateACLArgs(`C:\ProgramData\apimgr\ipgaze\server.d`, true)
	for _, grant := range []string{
		`NT SERVICE\ipgaze:(OI)(CI)F`,
		`NT AUTHORITY\SYSTEM:(OI)(CI)F`,
		`BUILTIN\Administrators:(OI)(CI)F`,
	} {
		found := false
		for _, arg := range got {
			if arg == grant {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Windows directory ACL arguments omit %q", grant)
		}
	}
}
