//go:build windows

package service

import (
	"fmt"
	"os"
)

// Daemonize is a no-op on Windows. Traditional Unix daemonization (fork+setsid)
// is not supported. Use --service --install for a Windows Service.
func Daemonize(lang string) error {
	fmt.Fprintln(os.Stderr, "Warning: --daemon is not supported on Windows")
	fmt.Fprintln(os.Stderr, "Use --service --install for Windows Service (it also enables and starts it)")
	return nil
}

// CloseDaemonStartupOutput is a no-op on Windows, where startup stays attached.
func CloseDaemonStartupOutput() error { return nil }
