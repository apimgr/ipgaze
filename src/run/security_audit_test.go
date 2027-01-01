package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	applog "github.com/apimgr/ipgaze/src/log"
)

func TestWriteAllowlistConfigAudit(t *testing.T) {
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	writeAllowlistConfigAudit(manager,
		[]config.AllowlistEntry{{CIDR: "192.0.2.1/32", Description: "old entry"}},
		[]config.AllowlistEntry{{CIDR: "192.0.2.2/32", Description: "new entry"}},
	)
	manager.Close()

	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	for _, expected := range []string{
		`"event_code":"security.ip_allowlisted"`,
		`"event_code":"security.ip_allowlist_removed"`,
		`"source":"config_file"`,
		`"actor":{"user":{"type":"system"}}`,
		`"cidr":"192.0.2.2/32"`,
		`"description":"new entry"`,
		`"cidr":"192.0.2.1/32"`,
	} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("audit log missing %q: %s", expected, data)
		}
	}
	if strings.Contains(string(data), `"ip"`) {
		t.Errorf("config-file audit actor unexpectedly has an IP: %s", data)
	}
}
