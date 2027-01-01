//go:build windows

package run

import (
	"testing"

	"github.com/apimgr/ipgaze/src/common/display"
	"golang.org/x/sys/windows"
)

func TestIsElevatedMatchesTokenElevation(t *testing.T) {
	if got, want := isElevated(), windows.Token(0).IsElevated(); got != want {
		t.Fatalf("isElevated() = %t, token elevation = %t", got, want)
	}
}

func TestWindowsUACAvailableRequiresInteractiveDesktop(t *testing.T) {
	tests := []struct {
		name string
		env  display.DisplayEnv
		want bool
	}{
		{name: "desktop", env: display.DisplayEnv{HasDisplay: true}, want: true},
		{name: "headless", env: display.DisplayEnv{IsTerminal: true}, want: false},
		{name: "ssh", env: display.DisplayEnv{HasDisplay: true, IsSSH: true}, want: false},
		{name: "mosh", env: display.DisplayEnv{HasDisplay: true, IsMosh: true}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := windowsUACAvailable(test.env); got != test.want {
				t.Errorf("windowsUACAvailable() = %t, want %t", got, test.want)
			}
		})
	}
}
