//go:build windows

package run

import (
	"testing"

	"github.com/apimgr/ipgaze/src/common/display"
)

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
