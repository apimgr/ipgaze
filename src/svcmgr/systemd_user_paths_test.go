package svcmgr

import (
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/paths"
)

func TestSystemdUserUnitIncludesResolvedDatabasePath(t *testing.T) {
	dirs := paths.Directories{
		Config: "/home/operator/.config/apimgr/ipgaze",
		Data:   "/home/operator/.local/share/apimgr/ipgaze",
		Cache:  "/home/operator/.cache/apimgr/ipgaze",
		Logs:   "/home/operator/.local/log/apimgr/ipgaze",
		Backup: "/home/operator/.local/share/Backups/apimgr/ipgaze",
		DB:     "/mnt/private-db/ipgaze",
	}
	unit := systemdUserUnitContent("/home/operator/bin/ipgaze", dirs)
	if !strings.Contains(unit, `ReadWritePaths=`+`"/home/operator/.config/apimgr/ipgaze"`+` `+`"/home/operator/.local/share/apimgr/ipgaze"`) {
		t.Fatalf("user systemd unit omitted resolved default write paths:\n%s", unit)
	}
	if !strings.Contains(unit, `-"/mnt/private-db/ipgaze"`) {
		t.Fatalf("user systemd unit omitted external effective DB path:\n%s", unit)
	}
}
