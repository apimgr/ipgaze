//go:build windows

package display

import "golang.org/x/sys/windows"

func unicodeEncodingAvailable() bool {
	codePage, err := windows.GetConsoleOutputCP()
	return err == nil && codePage == 65001
}
