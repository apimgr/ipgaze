//go:build windows

package svcmgr

import (
	"fmt"
	"os"

	"github.com/apimgr/ipgaze/src/common/i18n"
)

// Daemonize is a no-op on Windows. Traditional Unix daemonization (fork+setsid)
// is not supported. Use --service --install for a Windows Service.
func Daemonize(lang string) error {
	fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.windows_daemon_warning"))
	fmt.Fprintln(os.Stderr, i18n.Translate(lang, "cli.windows_service_hint"))
	return nil
}

// CloseDaemonStartupOutput is a no-op on Windows, where startup stays attached.
func CloseDaemonStartupOutput() error { return nil }
