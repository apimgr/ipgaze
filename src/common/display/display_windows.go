//go:build windows

package display

import (
	"os"

	"golang.org/x/sys/windows"
)

func (e *DisplayEnv) detectWindowsDisplay() {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	hwnd, _, _ := getConsoleWindow.Call()

	var sessionID uint32
	sessionErr := windows.ProcessIdToSessionId(uint32(os.Getpid()), &sessionID)
	hasDisplay, displayType := windowsDisplayState(
		sessionID,
		sessionErr == nil,
		hwnd != 0,
		os.Getenv("SESSIONNAME"),
	)
	e.HasDisplay = hasDisplay
	e.DisplayType = displayType
}
