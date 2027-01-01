package log

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteSMTPDeliveryRedactsTransactionDetails(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Protocols["smtp"]["delivery"] = LogFileConfig{
		Enabled: true, Filename: "maillog", Format: "json",
	}
	manager, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	manager.WriteSMTPDelivery(false, 1, "auth")
	manager.Close()

	data, err := os.ReadFile(filepath.Join(dir, "maillog"))
	if err != nil {
		t.Fatalf("read maillog: %v", err)
	}
	line := strings.TrimSpace(string(data))
	var record map[string]any
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		t.Fatalf("parse JSON record: %v", err)
	}
	if record["service"] != "smtp" || record["stream"] != "delivery" || record["outcome"] != "failure" || record["stage"] != "auth" {
		t.Fatalf("unexpected protocol record: %#v", record)
	}
	if strings.Contains(line, "password") || strings.Contains(line, "recipient@example") || strings.Contains(line, "smtp.internal") {
		t.Fatalf("protocol record contains sensitive transaction data: %s", line)
	}
}

func TestNewManagerRejectsUnsafeOrConflictingProtocolFiles(t *testing.T) {
	for name, filename := range map[string]string{
		"path separator":         "../maillog",
		"windows path separator": `C:\\logs\\maillog`,
		"existing stream":        "server.log",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Protocols["smtp"]["delivery"] = LogFileConfig{Enabled: true, Filename: filename, Format: "text"}
			if _, err := NewManager(t.TempDir(), cfg); err == nil {
				t.Fatalf("NewManager accepted protocol filename %q", filename)
			}
		})
	}
}
