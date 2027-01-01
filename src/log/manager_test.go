package log

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewManager_CreatesFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Debug.Enabled = true

	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Close()

	// Write one line to each log type
	m.WriteAccess("127.0.0.1 - - [01/Jan/2025:00:00:00 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"test\" req-1")
	m.WriteServer("INFO", "server started")
	m.WriteError("ERROR", "something failed")
	m.WriteApp("INFO", "user created", "id", "abc123", "ip", "1.2.3.4")
	m.WriteAuth("ipgaze", 1, "user", "bob", "result", "fail", "reason", "invalid_credentials")
	m.WriteAuditEvent("audit_001", "server.started", "server", "info", "success", "127.0.0.1", map[string]any{"version": "1.0.0"})
	m.WriteSecurity("Failed authentication attempt", "192.168.1.100")
	m.WriteDebug("debug detail")

	// Flush by closing
	m.Close()

	for _, name := range []string{"access.log", "server.log", "error.log", "app.log", "auth.log", "audit.log", "security.log", "debug.log"} {
		path := filepath.Join(dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("log file %s not created: %v", name, err)
			continue
		}
		if len(b) == 0 {
			t.Errorf("log file %s is empty", name)
		}
	}
}

func TestNewManager_MkdirFails(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Access.Enabled = true

	_, err := NewManager(filepath.Join(blocker, "sub"), cfg)
	if err == nil {
		t.Error("NewManager: expected error when a path component is a regular file, got nil")
	}
}

func TestOpenWriterRepairsConfiguredFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, []byte("existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writer, err := openWriter(dir, LogFileConfig{
		Enabled: true, Filename: "audit.log", Format: "json", FileMode: 0o600,
	}, "json", false)
	if err != nil {
		t.Fatalf("openWriter: %v", err)
	}
	defer writer.close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("audit mode = %04o, want 0600", got)
	}
}

func TestOpenWriterRejectsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.log")
	if err := os.WriteFile(target, []byte("keep mode\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := openWriter(dir, LogFileConfig{Enabled: true, Filename: "audit.log", FileMode: 0o600}, "json", false)
	if err == nil {
		t.Fatal("openWriter accepted a symlink log path")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("symlink target mode = %04o, want 0644", got)
	}
}

func TestManager_NilSafe(t *testing.T) {
	var m *Manager
	// None of these must panic
	m.WriteAccess("line")
	m.WriteServer("INFO", "msg")
	m.WriteError("ERROR", "msg")
	m.WriteApp("INFO", "msg")
	m.WriteAuth("prog", 1)
	m.WriteAudit(AuditEvent{})
	m.WriteAuditEvent("id", "ev", "cat", "info", "success", "ip", nil)
	m.WriteSecurity("msg", "ip")
	m.WriteDebug("msg")
	m.Close()
}

func TestWriteAccessRemovesControlCharacters(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.WriteAccess("first\nforged\tline\x1b\u0085\u009f")
	m.Close()
	data, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), "firstforgedline\n"; got != want {
		t.Fatalf("access log = %q, want %q", got, want)
	}
}

func TestManager_AuditJSON(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	m.WriteAuditEvent("audit_001", "config.updated", "config", "info", "success", "10.0.0.1",
		map[string]any{"changed_keys": []string{"server.port"}})
	m.Close()

	b, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 audit line, got %d", len(lines))
	}

	var evt struct {
		ClassUID int   `json:"class_uid"`
		TypeUID  int   `json:"type_uid"`
		Time     int64 `json:"time"`
		Metadata struct {
			UID       string `json:"uid"`
			EventCode string `json:"event_code"`
			Version   string `json:"version"`
		} `json:"metadata"`
		Actor struct {
			User struct {
				Type string `json:"type"`
			} `json:"user"`
		} `json:"actor"`
		Unmapped struct {
			Category string         `json:"category"`
			Prev     string         `json:"prev"`
			Details  map[string]any `json:"details"`
		} `json:"unmapped"`
		SourceEndpoint map[string]string `json:"src_endpoint"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &evt); err != nil {
		t.Fatalf("unmarshal audit event: %v", err)
	}
	if evt.Metadata.EventCode != "config.updated" {
		t.Errorf("event_code: got %q, want %q", evt.Metadata.EventCode, "config.updated")
	}
	if evt.Unmapped.Category != "config" {
		t.Errorf("category: got %q, want %q", evt.Unmapped.Category, "config")
	}
	if _, exists := evt.SourceEndpoint["ip"]; exists {
		t.Errorf("src_endpoint.ip should be omitted outside PCI DSS mode")
	}
	if evt.Actor.User.Type != "admin" {
		t.Errorf("actor.user.type: got %q, want admin", evt.Actor.User.Type)
	}
	if len(evt.Metadata.UID) != 26 {
		t.Errorf("metadata.uid: got %q, want a canonical 26-character ULID", evt.Metadata.UID)
	}
	if evt.Unmapped.Prev != emptyAuditHash {
		t.Errorf("unmapped.prev = %q, want the zero hash for the first entry", evt.Unmapped.Prev)
	}
	if evt.ClassUID != 3004 || evt.TypeUID != 300403 {
		t.Errorf("class/type uid = %d/%d, want 3004/300403", evt.ClassUID, evt.TypeUID)
	}
	if evt.Time <= 0 || evt.Metadata.Version != "1.10.0" {
		t.Errorf("missing OCSF time or schema version: time=%d version=%q", evt.Time, evt.Metadata.Version)
	}
}

func TestManager_AuditClientIPRequiresPCIDSSPolicy(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		want    string
	}{
		{name: "omitted by default"},
		{name: "included for PCI DSS", enabled: true, want: "203.0.113.7"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := DefaultConfig()
			cfg.Audit.IncludeClientIP = test.enabled
			manager, err := NewManager(dir, cfg)
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			manager.WriteAnonymousAuditEvent("security.test", "security", "warn", "failure", "203.0.113.7", nil)
			manager.Close()

			data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
			if err != nil {
				t.Fatalf("read audit.log: %v", err)
			}
			var event struct {
				SourceEndpoint map[string]string `json:"src_endpoint"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
				t.Fatalf("decode audit event: %v", err)
			}
			if event.SourceEndpoint["ip"] != test.want {
				t.Errorf("src_endpoint.ip = %q, want %q", event.SourceEndpoint["ip"], test.want)
			}
		})
	}
}

func TestManager_CEFFormatAndEscaping(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Audit.Format = "cef"
	cfg.Audit.IncludeClientIP = true
	manager, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	manager.WriteAudit(AuditEvent{
		ID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", Event: "security.report_received",
		Category: "security", Severity: "warn", Actor: AuditActor{Type: "operator", ID: "steward", IP: "203.0.113.7"},
		Details: map[string]any{"field": "bad=value\\path\nnext"}, Result: "success", Prev: emptyAuditHash,
	})
	manager.Close()

	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	line := strings.TrimSpace(string(data))
	for _, expected := range []string{
		"CEF:0|apimgr|ipgaze|", "|security.report_received|security.report_received|6|",
		"rt=", "externalId=01JHZQ8M3K5N7P9R2T4V6W8X0Y", "cs3Label=actorType", "cs3=admin", "cs1Label=prev", "cs1=" + emptyAuditHash,
		"src=203.0.113.7", `bad\=value\\\\path\\nnext`,
	} {
		if !strings.Contains(line, expected) {
			t.Errorf("CEF audit line missing %q: %s", expected, line)
		}
	}
	if broken := verifyAuditChainAt(dir, "audit.log"); broken != 0 {
		t.Errorf("CEF audit chain broken at line %d", broken)
	}
}

func TestNewManagerRejectsUnsupportedAuditFormat(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Audit.Format = "json"
	if _, err := NewManager(t.TempDir(), cfg); err == nil {
		t.Fatal("NewManager accepted unsupported audit format json")
	}
}

func TestAuditHashChainContinuesAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Audit.Keep = "forever"
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.WriteAuditEvent("", "one", "server", "info", "success", "", nil)
	m.audit.mu.Lock()
	m.audit.opened = time.Now().Add(-48 * time.Hour)
	m.audit.mu.Unlock()
	m.WriteAuditEvent("", "two", "server", "info", "success", "", nil)
	m.Close()
	if broken := verifyAuditChainAt(dir, "audit.log"); broken != 0 {
		t.Fatalf("current audit chain broken at line %d", broken)
	}
	anchor, err := os.ReadFile(filepath.Join(dir, "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(anchor))) != 64 {
		t.Fatalf("anchor = %q, want 64 lowercase hex characters", anchor)
	}
	info, err := os.Stat(filepath.Join(dir, "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("anchor permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestConfiguredAuditFilenameUsesMatchingAnchor(t *testing.T) {
	dir := t.TempDir()
	if err := writeAuditAnchor(dir, "events.jsonl", emptyAuditHash); err != nil {
		t.Fatal(err)
	}
	anchor, err := os.ReadFile(filepath.Join(dir, "events.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(anchor)) != emptyAuditHash {
		t.Fatalf("anchor = %q, want %q", anchor, emptyAuditHash)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.anchor")); !os.IsNotExist(err) {
		t.Fatalf("default audit anchor unexpectedly exists: err = %v", err)
	}
}

func TestAuditRotationReportsTamperedClosedFile(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Audit.Keep = "forever"
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.WriteAuditEvent("", "before", "server", "info", "success", "", nil)
	activePath := filepath.Join(dir, "audit.log")
	line, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(line), `"event_code":"before"`, `"event_code":"changed"`, 1)
	if tampered == string(line) {
		t.Fatal("could not prepare audit tamper fixture")
	}
	if err := os.WriteFile(activePath, []byte(tampered), 0o640); err != nil {
		t.Fatal(err)
	}
	m.audit.mu.Lock()
	m.audit.opened = time.Now().Add(-48 * time.Hour)
	m.audit.mu.Unlock()
	m.WriteAuditEvent("", "after", "server", "info", "success", "", nil)
	m.Close()

	entries, err := os.ReadDir(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	archive := ""
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "audit.log.") && isArchiveName("audit.log", entry.Name()) {
			archive = entry.Name()
			break
		}
	}
	if archive == "" {
		t.Fatal("audit rotation did not create an archive")
	}
	current, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(current), `"event_code":"security.audit_chain_broken"`) || !strings.Contains(string(current), archive) {
		t.Fatalf("rotation did not report the tampered closed file: %s", current)
	}
	if broken := verifyAuditChainAt(dir, "audit.log"); broken != 0 {
		t.Fatalf("current chain broken at %d after rotation warning", broken)
	}
}

func TestNewManagerReportsBrokenAuditChainOnce(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(`{"metadata":{"event_code":"edited"},"unmapped":{"prev":"wrong"}}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	first, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(first), `"event_code":"security.audit_chain_broken"`) {
		t.Fatalf("broken-chain event missing: %s", first)
	}
	assertSystemActorsHaveNoID(t, string(first))
	m, err = NewManager(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	second, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(second), `"event_code":"security.audit_chain_broken"`) != 1 {
		t.Fatalf("broken-chain warning was repeated: %s", second)
	}
}

func TestWriteAuditEventSystemActorOmitsID(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.WriteAuditEvent("", "server.started", "server", "info", "success", "", nil)
	m.Close()

	b, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	assertSystemActorsHaveNoID(t, string(b))
}

func TestManager_AuditUserAgentPolicy(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		actor   AuditActor
		input   string
		want    string
	}{
		{
			name: "enabled sanitizes and truncates at a UTF-8 boundary", enabled: true,
			actor: AuditActor{Type: "anonymous", IP: "203.0.113.5"},
			input: "\x00" + strings.Repeat("é", 128) + "ignored",
			want:  strings.Repeat("é", 128),
		},
		{
			name: "disabled omits user agent", enabled: false,
			actor: AuditActor{Type: "anonymous"}, input: "browser/1.0", want: "",
		},
		{
			name: "system actor omits user agent", enabled: true,
			actor: AuditActor{Type: "system"}, input: "browser/1.0", want: "",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := DefaultConfig()
			cfg.Audit.IncludeUserAgent = test.enabled
			manager, err := NewManager(dir, cfg)
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			manager.WriteRequestAudit(AuditEvent{
				Event: "security.test", Category: "security", Severity: "info", Actor: test.actor, Result: "success",
			}, test.input)
			manager.Close()

			data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
			if err != nil {
				t.Fatalf("read audit.log: %v", err)
			}
			var event struct {
				Request map[string]string `json:"http_request"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
				t.Fatalf("decode audit event: %v", err)
			}
			if event.Request["user_agent"] != test.want {
				t.Errorf("http_request.user_agent = %q, want %q", event.Request["user_agent"], test.want)
			}
			if test.want == "" && strings.Contains(string(data), `"user_agent"`) {
				t.Errorf("audit event contains omitted user_agent: %s", data)
			}
		})
	}
}

func assertSystemActorsHaveNoID(t *testing.T, data string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		var event struct {
			Actor struct {
				User struct {
					Type string `json:"type"`
					UID  string `json:"uid"`
				} `json:"user"`
			} `json:"actor"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("unmarshal audit event: %v", err)
		}
		if event.Actor.User.Type == "system" && event.Actor.User.UID != "" {
			t.Errorf("system actor.user.uid = %q; want omitted", event.Actor.User.UID)
		}
	}
}

func TestManager_AuditSourceJSON(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.WriteAudit(AuditEvent{Event: "api.request", Source: "mcp", Category: "api", Severity: "info", Result: "success"})
	m.Close()

	b, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	var evt struct {
		Unmapped struct {
			Source string `json:"source"`
		} `json:"unmapped"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(b))), &evt); err != nil {
		t.Fatalf("unmarshal audit event: %v", err)
	}
	if evt.Unmapped.Source != "mcp" {
		t.Errorf("unmapped.source: got %q, want mcp", evt.Unmapped.Source)
	}
}

func TestManager_ReconfigureSwitchesActiveWriter(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	manager, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	manager.WriteServer("INFO", "before reload")
	cfg.Server.Filename = "server-renamed.log"
	if err := manager.Reconfigure(cfg); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	manager.WriteServer("INFO", "after reload")
	manager.Close()

	oldLog, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatalf("read old server log: %v", err)
	}
	newLog, err := os.ReadFile(filepath.Join(dir, "server-renamed.log"))
	if err != nil {
		t.Fatalf("read replacement server log: %v", err)
	}
	if !strings.Contains(string(oldLog), "before reload") || strings.Contains(string(oldLog), "after reload") {
		t.Errorf("old server log has incorrect contents: %q", oldLog)
	}
	if !strings.Contains(string(newLog), "after reload") || strings.Contains(string(newLog), "before reload") {
		t.Errorf("replacement server log has incorrect contents: %q", newLog)
	}
}

func TestManager_AccessApache(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.WriteAccessRequest(AccessEntry{
		IP: "1.2.3.4", Method: "GET", Path: "/api/v1/ip", Proto: "HTTP/1.1",
		Status: 200, Bytes: 42, Referer: "-", UserAgent: "curl/7.0", RequestID: "req-123",
	})
	m.Close()

	b, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatalf("read access.log: %v", err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.HasPrefix(line, "1.2.3.4") {
		t.Errorf("access line does not start with IP: %q", line)
	}
	if !strings.Contains(line, `"GET /api/v1/ip HTTP/1.1"`) {
		t.Errorf("access line missing request: %q", line)
	}
	if !strings.Contains(line, "200") {
		t.Errorf("access line missing status 200: %q", line)
	}
}

func TestManager_SecurityFail2ban(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.WriteSecurity("Rate limit exceeded", "192.168.1.5")
	m.Close()

	b, err := os.ReadFile(filepath.Join(dir, "security.log"))
	if err != nil {
		t.Fatalf("read security.log: %v", err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.Contains(line, "[security]") {
		t.Errorf("security line missing [security] tag: %q", line)
	}
	if !strings.Contains(line, "192.168.1.5") {
		t.Errorf("security line missing IP: %q", line)
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Level != "warn" {
		t.Errorf("Level: got %q, want %q", cfg.Level, "warn")
	}
	if cfg.Access.Filename != "access.log" {
		t.Errorf("Access.Filename: got %q", cfg.Access.Filename)
	}
	if cfg.Audit.Format != "ocsf" {
		t.Errorf("Audit.Format: got %q, want ocsf", cfg.Audit.Format)
	}
	if !cfg.Audit.Enabled {
		t.Error("Audit.Enabled should be true by default")
	}
	if cfg.Debug.Enabled {
		t.Error("Debug.Enabled should be false by default")
	}
}
