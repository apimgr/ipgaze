//go:build !gui || (!linux && !darwin && !windows)

package gui

import (
	"errors"

	"github.com/apimgr/ipgaze/src/client/api"
)

var errUnavailable = errors.New("GUI support is not built for this platform")

func IsGUIAvailable() bool { return false }

func LaunchGUI(_ *api.APIClient, _, _, _, _, _ string) error { return errUnavailable }

func LaunchSetupWizard(_, _, _ string) (string, string, bool, bool, bool, error) {
	return "", "", false, false, false, errUnavailable
}

func AutostartSupported() bool { return false }

func AutostartEnabled() bool { return false }

func SetAutostartEnabled(bool) error { return errUnavailable }
