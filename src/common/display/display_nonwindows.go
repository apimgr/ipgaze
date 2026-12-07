//go:build !windows

package display

func (e *DisplayEnv) detectWindowsDisplay() {
	e.HasDisplay = false
	e.DisplayType = "none"
}
