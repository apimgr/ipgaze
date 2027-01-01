//go:build !linux && !darwin && !windows

package gui

import "errors"

var errUnavailable = errors.New("GUI support is not built for this platform")

func guiBackendAvailable() bool { return false }

func newGUIWindow(string, int, int) (guiWindow, error) { return nil, errUnavailable }

func AutostartSupported() bool { return false }

func AutostartEnabled() bool { return false }

func SetAutostartEnabled(bool) error { return errUnavailable }
