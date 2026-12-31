package run

import (
	"bytes"
	"context"
	"crypto"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/google/uuid"

	"github.com/apimgr/ipgaze/src/cache"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/email"
	applog "github.com/apimgr/ipgaze/src/log"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/pgp"
	"github.com/apimgr/ipgaze/src/security"
)

func TestDeleteOwnerTokenCacheEntries(t *testing.T) {
	ownerCache, err := cache.NewCache(config.CacheConfig{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ownerCache.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tokenHash := "abc123"
	key := "owner-token:" + tokenHash
	if err := ownerCache.Set(ctx, key, []byte(`{"token_id":"id"}`), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := deleteOwnerTokenCacheEntries(ctx, ownerCache, []string{"", tokenHash}); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerCache.Get(ctx, key); err != cache.ErrNotFound {
		t.Fatalf("cache lookup after invalidation error = %v, want cache.ErrNotFound", err)
	}
}

// openTestDB returns an in-memory sqlite database with the full application
// schema applied, for exercising maintenance-command DB logic in isolation.
func openTestDB(t *testing.T) *db.Store {
	t.Helper()
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	return conn
}

func legacyV6PGPKeypair(t *testing.T) *pgp.Keypair {
	t.Helper()
	keyConfig := &packet.Config{
		DefaultHash:     crypto.SHA512,
		Algorithm:       packet.PubKeyAlgoEd25519,
		Curve:           packet.Curve25519,
		KeyLifetimeSecs: uint32(pgp.KeyLifetime / time.Second),
		SigLifetimeSecs: uint32(pgp.KeyLifetime / time.Second),
		Time:            time.Now,
		V6Keys:          true,
	}
	entity, err := openpgp.NewEntity("ipgaze Security", "", "security@example.com", keyConfig)
	if err != nil {
		t.Fatalf("generate legacy v6 PGP entity: %v", err)
	}
	encode := func(blockType string, serialize func(io.WriteCloser) error) string {
		var buf bytes.Buffer
		writer, err := armor.Encode(&buf, blockType, nil)
		if err != nil {
			t.Fatalf("armor legacy v6 PGP key: %v", err)
		}
		if err := serialize(writer); err != nil {
			_ = writer.Close()
			t.Fatalf("serialize legacy v6 PGP key: %v", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close legacy v6 PGP armor: %v", err)
		}
		return buf.String()
	}
	publicArmor := encode(openpgp.PublicKeyType, func(writer io.WriteCloser) error { return entity.Serialize(writer) })
	privateArmor := encode(openpgp.PrivateKeyType, func(writer io.WriteCloser) error { return entity.SerializePrivate(writer, keyConfig) })
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	return &pgp.Keypair{
		Entity: entity, Fingerprint: pgp.Fingerprint(entity), PublicArmor: publicArmor,
		PrivateArmor: privateArmor, CreatedAt: createdAt, ExpiresAt: createdAt.Add(pgp.KeyLifetime),
	}
}

func TestRemoteDatabaseHasDataDistinguishesSchemaDefaultsFromUserState(t *testing.T) {
	conn := openTestDB(t)
	hasData, err := remoteDatabaseHasData(conn)
	if err != nil || hasData {
		t.Fatalf("empty database hasData = %v, err=%v; want false, nil", hasData, err)
	}
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES('restored-owner')`); err != nil {
		t.Fatal(err)
	}
	hasData, err = remoteDatabaseHasData(conn)
	if err != nil || !hasData {
		t.Fatalf("database with an owner hasData = %v, err=%v; want true, nil", hasData, err)
	}
}

func TestRemoteDatabaseHasDataChecksEveryProjectTableExceptAppSecrets(t *testing.T) {
	tests := []struct {
		name   string
		insert string
		args   []any
	}{
		{"server_state", `INSERT INTO server_state(key,value) VALUES('key','value')`, nil},
		{"rate_limits", `INSERT INTO rate_limits(key) VALUES('key')`, nil},
		{"audit_log", `INSERT INTO audit_log(category,action) VALUES('test','test')`, nil},
		{"scheduler_tasks", `INSERT INTO scheduler_tasks(id,name,schedule) VALUES('task','task','@daily')`, nil},
		{"scheduler_history", `INSERT INTO scheduler_history(task_id,started_at,status) VALUES('task',1,'success')`, nil},
		{"update_check_state", `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES('server','stable','1.0.0','1.0.0',0,1)`, nil},
		{"backups", `INSERT INTO backups(filename,filepath,size_bytes) VALUES('backup.tar.gz','/backup.tar.gz',1)`, nil},
		{"owners", `INSERT INTO owners(id) VALUES('restored-owner')`, nil},
		{"api_tokens", `INSERT INTO owners(id) VALUES('token-owner'); INSERT INTO api_tokens(id,owner_id,kind,token_hash,token_prefix,token_last4,token_enc) VALUES('token','token-owner','primary','hash','prefix','last4','encrypted')`, nil},
		{"token_view_nonces", `INSERT INTO token_view_nonces(nonce,expires_at) VALUES('nonce',1)`, nil},
		{"pgp_keypairs", `INSERT INTO pgp_keypairs(fingerprint,expires_at) VALUES('fingerprint',1)`, nil},
		{"security_pgp_key_metadata", `INSERT INTO security_pgp_key_metadata(id,fingerprint,created_at) VALUES(1,'FINGERPRINT',CURRENT_TIMESTAMP)`, nil},
		{"ip_blocks", `INSERT INTO ip_blocks(ip,expires_at) VALUES('192.0.2.1',1)`, nil},
		{"security_reports", `INSERT INTO security_reports(tracking_id,id_window,severity,component,body_enc,body_alg,token_hash) VALUES('tracking',1,'low','test',X'01','test','hash')`, nil},
		{"security_thanks", `INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES('tracking','researcher','low','2026-01-01')`, nil},
		{"captcha_challenges", `INSERT INTO captcha_challenges(id,answer_hash,expires_at) VALUES('challenge','hash','2026-01-01T00:00:00Z')`, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn := openTestDB(t)
			if _, err := conn.Exec(test.insert, test.args...); err != nil {
				t.Fatalf("insert %s row: %v", test.name, err)
			}
			hasData, err := remoteDatabaseHasData(conn)
			if err != nil || !hasData {
				t.Fatalf("database with %s row hasData = %v, err=%v; want true, nil", test.name, hasData, err)
			}
		})
	}

	t.Run("system owner and app secrets are excluded", func(t *testing.T) {
		conn := openTestDB(t)
		if _, err := conn.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('live','value','2026-01-01T00:00:00Z')`); err != nil {
			t.Fatal(err)
		}
		hasData, err := remoteDatabaseHasData(conn)
		if err != nil || hasData {
			t.Fatalf("database with only system owner and app_secrets hasData = %v, err=%v; want false, nil", hasData, err)
		}
	})
}

func ensureTestOwner(t *testing.T, conn *db.Store, owner string) {
	t.Helper()
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES(?) ON CONFLICT(id) DO NOTHING`, owner); err != nil {
		t.Fatal(err)
	}
}

func TestIsDatabaseEmpty_EmptyDatabase(t *testing.T) {
	conn := openTestDB(t)
	if !isDatabaseEmpty(conn) {
		t.Error("isDatabaseEmpty on fresh schema = false, want true")
	}
}

func TestIsDatabaseEmpty_WithAuditRow(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO audit_log (category, action) VALUES ('x','y')`); err != nil {
		t.Fatalf("insert audit_log: %v", err)
	}
	if !isDatabaseEmpty(conn) {
		t.Error("isDatabaseEmpty with audit row = false, want true")
	}
}

func TestIsDatabaseEmpty_WithBackupRow(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO backups (filename, filepath, size_bytes) VALUES ('backup.zip','backup.zip',1)`); err != nil {
		t.Fatalf("insert backup: %v", err)
	}
	if isDatabaseEmpty(conn) {
		t.Error("isDatabaseEmpty with backup row = true, want false")
	}
}

func TestIsDatabaseEmpty_WithTokenRow(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES ('owner-token-test')`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if _, err := conn.Exec(`INSERT INTO api_tokens (id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES ('00000000-0000-7000-8000-000000000001','owner-token-test','primary','h','own_test','last','encrypted')`); err != nil {
		t.Fatalf("insert api_tokens: %v", err)
	}
	if isDatabaseEmpty(conn) {
		t.Error("isDatabaseEmpty with token row = true, want false")
	}
}

func TestIsDatabaseEmpty_MissingTable(t *testing.T) {
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if isDatabaseEmpty(conn) {
		t.Error("isDatabaseEmpty on schemaless db = true, want false")
	}
}

func TestMaintenanceMode_NoArgs_DefaultsToProduction(t *testing.T) {
	t.Setenv("DEBUG", "")
	t.Setenv("MODE", "")
	appmode.FromEnv()
	cfg := config.DefaultConfig()
	cfg.Server.Mode = ""
	out := captureStdout(func() { maintenanceMode(nil, cfg) })
	if !strings.Contains(out, "Current mode: production") {
		t.Errorf("output = %q, want it to contain 'Current mode: production'", out)
	}
}

func TestMaintenanceMode_NoArgs_ReportsConfiguredMode(t *testing.T) {
	t.Setenv("DEBUG", "")
	t.Setenv("MODE", "development")
	appmode.FromEnv()
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	out := captureStdout(func() { maintenanceMode(nil, cfg) })
	if !strings.Contains(out, "Current mode: development") {
		t.Errorf("output = %q, want it to contain 'Current mode: development'", out)
	}
}

func TestMaintenanceMode_NoArgs_ReportsDebugState(t *testing.T) {
	t.Setenv("DEBUG", "true")
	t.Setenv("MODE", "development")
	appmode.FromEnv()
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	out := captureStdout(func() { maintenanceMode(nil, cfg) })
	if !strings.Contains(out, "Current mode: development [debugging]") {
		t.Errorf("output = %q, want it to include the active debug state", out)
	}
}

func TestMaintenanceCompliance_ReportsConfiguredValues(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Compliance.GDPR = true
	cfg.Privacy.Data.Sold = false
	cfg.Privacy.Retention.Period = config.LocalizedText{Text: "90d"}
	logsDir := t.TempDir()
	out := captureStdout(func() { maintenanceCompliance(nil, cfg, logsDir, nil) })
	if !strings.Contains(out, "IPGaze Compliance Report") {
		t.Errorf("output missing report header: %q", out)
	}
	if !strings.Contains(out, "Compliance mode enabled:  true") {
		t.Errorf("output missing compliance flag: %q", out)
	}
	if !strings.Contains(out, "Retention period:  90d") {
		t.Errorf("output missing retention period: %q", out)
	}
	if !strings.Contains(out, "audit log minimum: 12m") {
		t.Errorf("output missing GDPR audit retention floor: %q", out)
	}
}

func TestAuditKeepWithComplianceFloor(t *testing.T) {
	tests := []struct {
		name          string
		configured    string
		minimumMonths int
		want          string
	}{
		{name: "no compliance floor", configured: "none", want: "none"},
		{name: "floor replaces none", configured: "none", minimumMonths: 12, want: "12m"},
		{name: "hipaa floor", configured: "90d", minimumMonths: 72, want: "72m"},
		{name: "longer age retained", configured: "80m", minimumMonths: 72, want: "80m"},
		{name: "longer week age retained", configured: "400w", minimumMonths: 72, want: "400w"},
		{name: "forever retained", configured: "forever", minimumMonths: 72, want: "forever"},
		{name: "count cannot satisfy floor", configured: "20", minimumMonths: 12, want: "12m"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := auditKeepWithComplianceFloor(test.configured, test.minimumMonths); got != test.want {
				t.Errorf("auditKeepWithComplianceFloor(%q, %d) = %q, want %q", test.configured, test.minimumMonths, got, test.want)
			}
		})
	}
}

func TestMaintenanceCompliance_ReportSubcommandAccepted(t *testing.T) {
	cfg := config.DefaultConfig()
	logsDir := t.TempDir()
	out := captureStdout(func() { maintenanceCompliance([]string{"report"}, cfg, logsDir, nil) })
	if !strings.Contains(out, "IPGaze Compliance Report") {
		t.Errorf("output missing report header: %q", out)
	}
}

func TestComplianceCountsAreOwnerScopedAndExcludeClosedReports(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES ('owner-a'), ('owner-b')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO api_tokens(id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES ('00000000-0000-7000-8000-000000000002','owner-a','primary','h-a','prefix-a','last','enc')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO security_reports(tracking_id, id_window, severity, component, body_enc, body_alg, token_hash, closed_at) VALUES ('open',0,'low','api',X'00','aes-256-gcm','h1',NULL), ('closed',0,'low','api',X'00','aes-256-gcm','h2',?)`, time.Date(1970, 1, 1, 0, 0, 1, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	owners, tokens, reports, err := complianceCounts(conn)
	if err != nil {
		t.Fatal(err)
	}
	if owners != 2 || tokens != 1 || reports != 1 {
		t.Fatalf("counts = owners:%d tokens:%d reports:%d", owners, tokens, reports)
	}
}

func TestVerifyAuditLogIntegrityUsesConfiguredFilenameAnchor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compliance-events.jsonl")
	previous := strings.Repeat("a", 64)
	line := `{"prev":"` + previous + `","event":"one"}`
	if err := os.WriteFile(filepath.Join(dir, "compliance-events.anchor"), []byte(previous+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.anchor"), []byte(strings.Repeat("0", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, brokenLine, err := verifyAuditLogIntegrity(path)
	if err != nil || entries != 1 || brokenLine != 0 {
		t.Fatalf("configured audit filename chain = (%d,%d,%v), want (1,0,nil)", entries, brokenLine, err)
	}
}

func TestVerifyAuditLogIntegrityChecksHashChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	first := `{"prev":"` + strings.Repeat("0", 64) + `","event":"one"}`
	if err := os.WriteFile(path, []byte(first+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	entries, brokenLine, err := verifyAuditLogIntegrity(path)
	if err != nil || entries != 1 || brokenLine != 0 {
		t.Fatalf("valid one-entry chain = (%d,%d,%v)", entries, brokenLine, err)
	}
	if err := os.WriteFile(path, []byte(first+"\n"+`{"prev":"wrong","event":"two"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	entries, brokenLine, err = verifyAuditLogIntegrity(path)
	if err != nil || entries != 2 || brokenLine != 2 {
		t.Fatalf("broken chain = (%d,%d,%v), want broken line 2", entries, brokenLine, err)
	}
}

func TestMaintenanceTokenList_EmptyDatabase(t *testing.T) {
	conn := openTestDB(t)
	out := captureStdout(func() { maintenanceTokenList(conn) })
	if !strings.Contains(out, "No tokens found.") {
		t.Errorf("output = %q, want it to contain 'No tokens found.'", out)
	}
}

func TestMaintenanceTokenList_ListsActiveAndRevoked(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES ('owner-active'), ('owner-revoked')`); err != nil {
		t.Fatalf("insert owners: %v", err)
	}
	if _, err := conn.Exec(`INSERT INTO api_tokens (id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES ('00000000-0000-7000-8000-000000000003','owner-active','primary','h1','abc123','last','encrypted')`); err != nil {
		t.Fatalf("insert active token: %v", err)
	}
	if _, err := conn.Exec(`INSERT INTO api_tokens (id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc, revoked_at) VALUES ('00000000-0000-7000-8000-000000000004','owner-revoked','primary','h2','def456','last','encrypted', 1)`); err != nil {
		t.Fatalf("insert revoked token: %v", err)
	}
	out := captureStdout(func() { maintenanceTokenList(conn) })
	if !strings.Contains(out, "abc123") || !strings.Contains(out, "active") {
		t.Errorf("output missing active token row: %q", out)
	}
	if !strings.Contains(out, "def456") || !strings.Contains(out, "revoked") {
		t.Errorf("output missing revoked token row: %q", out)
	}
}

func TestMaintenanceTokenRevoke_UnknownPrefix(t *testing.T) {
	conn := openTestDB(t)
	logsDir := t.TempDir()
	cfg := config.DefaultConfig()
	out := captureStdout(func() { maintenanceTokenRevoke(conn, "nosuch", logsDir, cfg) })
	if !strings.Contains(out, `No active token found with prefix nosuch.`) {
		t.Errorf("output = %q, want unknown-prefix message", out)
	}
}

func TestMaintenanceTokenRevoke_RevokesMatchingToken(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES ('owner-revoke-test')`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	ensureTestOwner(t, conn, "owner-revoke-test")
	if _, err := conn.Exec(`INSERT INTO api_tokens (id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES ('00000000-0000-7000-8000-000000000005','owner-revoke-test','primary','h1','xyz789','last','encrypted')`); err != nil {
		t.Fatalf("insert token: %v", err)
	}
	logsDir := t.TempDir()
	cfg := config.DefaultConfig()
	out := captureStdout(func() { maintenanceTokenRevoke(conn, "xyz789", logsDir, cfg) })
	if !strings.Contains(out, "Token xyz789 revoked.") {
		t.Errorf("output = %q, want revocation confirmation", out)
	}
	var revokedAt sql.NullInt64
	if err := conn.QueryRow(`SELECT revoked_at FROM api_tokens WHERE token_prefix = 'xyz789'`).Scan(&revokedAt); err != nil {
		t.Fatalf("query revoked_at: %v", err)
	}
	if !revokedAt.Valid {
		t.Error("revoked_at not set after revoke")
	}
}

func TestMaintenanceDataExport_WritesOwnerScopedDisclosure(t *testing.T) {
	conn := openTestDB(t)
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES ('owner-export-test')`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	ensureTestOwner(t, conn, "owner-export-test")
	if _, err := conn.Exec(`INSERT INTO api_tokens (id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES ('00000000-0000-7000-8000-000000000006','owner-export-test','primary','h1','abc','last','encrypted')`); err != nil {
		t.Fatalf("insert token: %v", err)
	}
	if _, err := conn.Exec(`INSERT INTO owners(id) VALUES ('owner-other-test')`); err != nil {
		t.Fatal(err)
	}
	ensureTestOwner(t, conn, "owner-other-test")
	if _, err := conn.Exec(`INSERT INTO api_tokens (id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES ('00000000-0000-7000-8000-000000000007','owner-other-test','primary','h2','other-prefix','last','other-encrypted')`); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(t.TempDir(), "owner-export.json")
	if err := maintenanceDataExport(conn, "owner-export-test", outputPath, t.TempDir(), config.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}

	var report map[string]any
	if err := json.Unmarshal(contents, &report); err != nil {
		t.Fatalf("output is not valid JSON: %v\noutput: %s", err, contents)
	}
	if report["format"] != float64(1) || report["owner"].(map[string]any)["id"] != "owner-export-test" {
		t.Errorf("unexpected owner disclosure: %v", report)
	}
	if report["resources"].([]any) == nil || len(report["resources"].([]any)) != 0 {
		t.Errorf("resources = %v, want empty list for this stateless product", report["resources"])
	}
	if strings.Contains(string(contents), "encrypted") || !strings.Contains(string(contents), "abc") {
		t.Errorf("export leaked token material or omitted prefix: %s", contents)
	}
	if strings.Contains(string(contents), "owner-other-test") || strings.Contains(string(contents), "other-prefix") {
		t.Errorf("export included another owner's data: %s", contents)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("export permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestMaintenanceOwnerDeletionContextHasFiveMinuteDeadline(t *testing.T) {
	ctx, cancel := maintenanceOwnerDeletionContext()
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("owner deletion context has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 4*time.Minute+59*time.Second || remaining > 5*time.Minute {
		t.Fatalf("owner deletion deadline has %s remaining, want close to five minutes", remaining)
	}
}

func TestMaintenanceDataDelete_DeletesOnlyOwnerAndTokens(t *testing.T) {
	conn := openTestDB(t)
	for _, owner := range []string{"owner-delete-test", "owner-keep-test"} {
		if _, err := conn.Exec(`INSERT INTO owners(id) VALUES (?)`, owner); err != nil {
			t.Fatal(err)
		}
		ensureTestOwner(t, conn, owner)
		tokenID, idErr := uuid.NewV7()
		if idErr != nil {
			t.Fatal(idErr)
		}
		if _, err := conn.Exec(`INSERT INTO api_tokens(id,owner_id, kind, token_hash, token_prefix, token_last4, token_enc) VALUES (?, ?, 'primary', ?, ?, 'last', 'encrypted')`, tokenID.String(), owner, owner+"-hash", owner+"-prefix"); err != nil {
			t.Fatal(err)
		}
	}
	if err := maintenanceDataDelete(conn, "owner-delete-test", t.TempDir(), config.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	var owners, tokens int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = 'owner-delete-test'`).Scan(&owners); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id = 'owner-delete-test'`).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if owners != 0 || tokens != 0 {
		t.Fatalf("deleted owner/tokens remain: %d/%d", owners, tokens)
	}
	if err := conn.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = 'owner-keep-test'`).Scan(&owners); err != nil {
		t.Fatal(err)
	}
	if owners != 1 {
		t.Fatalf("unrelated owner count = %d, want 1", owners)
	}
	var auditCount int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 {
		t.Errorf("data deletion rewrote the append-only database audit log: count %d", auditCount)
	}
	var rateLimits int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM rate_limits`).Scan(&rateLimits); err != nil {
		t.Fatal(err)
	}
	if rateLimits != 0 {
		t.Errorf("unexpected rate-limit rows: %d", rateLimits)
	}
	if _, err := conn.Exec(`INSERT INTO rate_limits(key, count) VALUES('preserve','1')`); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`SELECT COUNT(*) FROM rate_limits`).Scan(&rateLimits); err != nil || rateLimits != 1 {
		t.Errorf("operational data unexpectedly affected: count=%d err=%v", rateLimits, err)
	}
}

func TestBuildLogConfig_MapsLoggingFields(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Logging.Level = "debug"
	cfg.Server.Logging.Access.Filename = "access.log"
	cfg.Server.Token = "server-secret"
	cfg.Notify.Email.SMTP.Password = "smtp-secret"
	cfg.Server.Contact.Admin.Webhooks.Telegram = "https://hooks.example/credential"
	cfg.Server.Contact.Admin.Webhooks.TelegramSecret = "webhook-secret"
	lc := buildLogConfig(cfg)
	if lc.Level != "debug" {
		t.Errorf("Level = %q, want debug", lc.Level)
	}
	if lc.Access.Filename != "access.log" {
		t.Errorf("Access.Filename = %q, want access.log", lc.Access.Filename)
	}
	for _, secret := range []string{"server-secret", "smtp-secret", "https://hooks.example/credential", "webhook-secret"} {
		if !strings.Contains(strings.Join(lc.Remote.RedactValues, "\x00"), secret) {
			t.Errorf("remote redaction values do not contain configured secret %q", secret)
		}
	}
}

func TestBuildLogConfigAppliesComplianceAuditRetentionFloor(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Compliance.HIPAA = true
	cfg.Server.Logging.Audit.Keep = "none"
	if got := buildLogConfig(cfg).Audit.Keep; got != "72m" {
		t.Fatalf("audit keep = %q, want HIPAA minimum 72m", got)
	}
}

func TestBuildLogConfigKeepsSystemAuditModeAfterPrivilegeDrop(t *testing.T) {
	if _, err := user.LookupGroup("root"); err != nil {
		t.Skipf("root group unavailable: %v", err)
	}
	previous := auditPermissionsSystemMode.Load()
	auditPermissionsSystemMode.Store(true)
	t.Cleanup(func() { auditPermissionsSystemMode.Store(previous) })
	cfg := config.DefaultConfig()
	cfg.Server.Logging.Audit.Group = "root"
	if got := buildLogConfig(cfg).Audit.FileMode; got != 0o640 {
		t.Fatalf("system audit file mode = %04o after privilege drop, want 0640", got)
	}
}

func TestEffectiveLogLevelFollowsModeUnlessConfigured(t *testing.T) {
	t.Setenv("DEBUG", "false")
	tests := []struct {
		name  string
		mode  string
		level string
		want  string
	}{
		{name: "production default", mode: "production", want: "info"},
		{name: "development default", mode: "development", want: "debug"},
		{name: "debug mode default", mode: "debug", want: "debug"},
		{name: "configured override", mode: "development", level: "warn", want: "warn"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("MODE", test.mode)
			appmode.FromEnv()
			cfg := config.DefaultConfig()
			cfg.Server.Mode = test.mode
			cfg.Server.Logging.Level = test.level
			if got := effectiveLogLevel(cfg); got != test.want {
				t.Fatalf("effectiveLogLevel() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRuntimeLogWriterFiltersAtConfiguredLevel(t *testing.T) {
	logDir := t.TempDir()
	manager, err := applog.NewManager(logDir, applog.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	previous := runtimeMinimumLogLevel.Level()
	t.Cleanup(func() { runtimeMinimumLogLevel.Set(previous) })
	writer := runtimeLogWriter{manager: manager}

	runtimeMinimumLogLevel.Set(slog.LevelInfo)
	if _, err := writer.Write([]byte("2026/12/03 15:00:00 DEBUG hidden detail\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("INFO startup complete\n")); err != nil {
		t.Fatal(err)
	}
	runtimeMinimumLogLevel.Set(slog.LevelDebug)
	if _, err := writer.Write([]byte("2026/12/03 15:00:01 DEBUG visible detail\n")); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(logDir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if strings.Contains(got, "hidden detail") || !strings.Contains(got, "startup complete") || !strings.Contains(got, "visible detail") {
		t.Fatalf("runtime log filtering produced unexpected output: %s", got)
	}
}

func TestDetectSMTPForReloadRetriesWithoutConfiguredHost(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	calls := 0
	detect := func(gatewayIP, fqdn, globalIPv4 string) (*email.ProbeResult, error) {
		calls++
		if gatewayIP != "192.0.2.1" || fqdn != "mail.example.test" || globalIPv4 != "198.51.100.2" {
			t.Fatalf("SMTP autodetect args = %q, %q, %q", gatewayIP, fqdn, globalIPv4)
		}
		return &email.ProbeResult{Host: "relay.example.test", Port: 2525}, nil
	}
	for range 2 {
		cfg := email.SMTPConfig{Port: 587}
		if !detectSMTPForReload(&cfg, "192.0.2.1", "mail.example.test", "198.51.100.2", detect) {
			t.Fatal("SMTP autodetection did not run for a reload without a configured host")
		}
		if cfg.Host != "relay.example.test" || cfg.Port != 2525 {
			t.Fatalf("detected SMTP endpoint = %s:%d", cfg.Host, cfg.Port)
		}
	}
	if calls != 2 {
		t.Fatalf("autodetection calls = %d, want one on each reload", calls)
	}
}

func TestRequireTypedConfirmation_EOFReturnsFalse(t *testing.T) {
	out := captureStdout(func() {
		if requireTypedConfirmation("EXPECTED PHRASE", "confirm: ") {
			t.Error("requireTypedConfirmation with no stdin input = true, want false")
		}
	})
	if !strings.Contains(out, "confirm: ") {
		t.Errorf("output = %q, want prompt to be printed", out)
	}
}

func TestOpenMaintenanceDB_CreatesSqliteFile(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Database.Driver = "sqlite"
	// openMaintenanceDB resolves the sqlite path from dirs.Data (NewDB
	// appends "db/server.db"), so Data must point at the tempdir. Setting
	// only DB left Data empty, causing NewDB to create db/server.db relative
	// to the test's working directory (src/db/server.db) instead.
	dirs := paths.Directories{Data: tmpDir, DB: filepath.Join(tmpDir, "db")}

	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		t.Fatalf("openMaintenanceDB: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if !isDatabaseEmpty(conn) {
		t.Error("freshly created db reported non-empty")
	}
}

func TestMaintenanceBackupTestDecryptsExtractedKey(t *testing.T) {
	tmpDir := t.TempDir()
	configDir := filepath.Join(tmpDir, "config")
	dirs := paths.Directories{Data: tmpDir, DB: filepath.Join(tmpDir, "db")}
	cfg := config.DefaultConfig()
	cfg.Database.Driver = "sqlite"
	conn, err := openMaintenanceDB(cfg, dirs)
	if err != nil {
		t.Fatalf("openMaintenanceDB: %v", err)
	}
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	keypair, err := pgp.Generate("IPGaze", "security@example.test")
	if err != nil {
		t.Fatalf("generate PGP keypair: %v", err)
	}
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	serverYAML := "server:\n  security:\n    encryption_key: " + cfg.Security.EncryptionKey + "\n"
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverYAML), 0600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	if err := pgp.SaveKeypair(configDir, keypair, secret); err != nil {
		t.Fatalf("SaveKeypair: %v", err)
	}
	archivePath := filepath.Join(tmpDir, "backup.tar.gz")
	if err := maintenanceBackup(cfg, configDir, tmpDir, dirs.DB, archivePath, true, true, false, nil); err != nil {
		t.Fatalf("maintenanceBackup: %v", err)
	}
	if err := maintenanceBackupTest(configDir, cfg, dirs, archivePath); err != nil {
		t.Fatalf("maintenanceBackupTest: %v", err)
	}

	baseArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read full backup: %v", err)
	}
	baseManifest, err := readBackupManifest(baseArchive)
	if err != nil {
		t.Fatalf("read full backup manifest: %v", err)
	}
	baseDigest, ok := baseManifest["sha256"].(string)
	if !ok {
		t.Fatal("full backup manifest has no checksum")
	}
	baseFiles, err := readBackupArchiveFiles(baseArchive)
	if err != nil {
		t.Fatalf("read full backup files: %v", err)
	}
	currentFiles := make([]backupFileRecord, 0, len(baseFiles)-1)
	for _, file := range baseFiles {
		if file.Path != "config/security/pgp.pub.asc" {
			currentFiles = append(currentFiles, file)
		}
	}
	if len(currentFiles) == len(baseFiles) {
		t.Fatal("full backup does not contain the PGP public key fixture")
	}
	layout := backupArchiveLayout{
		configDir: configDir, dataDir: tmpDir, dbDir: dirs.DB, cacheDir: cfg.Cache.Dir,
		sourceDriver: "sqlite", includeSSL: true, includeData: true,
	}
	incremental, err := buildIncrementalBackupArchiveFromFiles(map[string]interface{}{
		"snapshot_at": time.Now().UTC().Format(time.RFC3339Nano),
	}, currentFiles, baseArchive, filepath.Base(archivePath), baseDigest, layout)
	if err != nil {
		t.Fatalf("build incremental backup with deleted PGP public key: %v", err)
	}
	incrementalPath := filepath.Join(tmpDir, "ipgaze-daily.tar.gz")
	if err := os.WriteFile(incrementalPath, incremental, 0o600); err != nil {
		t.Fatalf("write incremental backup: %v", err)
	}
	if err := maintenanceBackupTest(configDir, cfg, dirs, incrementalPath); err == nil {
		t.Fatal("maintenanceBackupTest accepted an incremental that deletes its PGP public key")
	}
}

// TestRotateInstallationSecret_ReencryptsPGPKey covers the installation_secret
// branch of `--maintenance secret rotate` (AI.md PART 11 "Secret Rotation"):
// the secret must change and the on-disk PGP private key must remain
// decryptable, now under the new secret.
func TestRotateInstallationSecret_ReencryptsPGPKey(t *testing.T) {
	conn := openTestDB(t)
	configDir := t.TempDir()
	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("create audit log manager: %v", err)
	}
	defer logMgr.Close()

	oldSecret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}

	const wantArmor = "-----BEGIN PGP PRIVATE KEY BLOCK-----\ntest\n-----END PGP PRIVATE KEY BLOCK-----\n"
	kp := &pgp.Keypair{PublicArmor: "pub", PrivateArmor: wantArmor}
	if err := pgp.SaveKeypair(configDir, kp, oldSecret); err != nil {
		t.Fatalf("pgp.Save: %v", err)
	}

	rotateInstallationSecret(conn, configDir, logMgr)

	newSecret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatalf("GetOrCreateSecret after rotate: %v", err)
	}
	if string(newSecret) == string(oldSecret) {
		t.Fatal("installation_secret did not change after rotation")
	}

	gotArmor, err := pgp.LoadPrivateArmor(configDir, newSecret)
	if err != nil {
		t.Fatalf("LoadPrivateArmor with new secret: %v", err)
	}
	if gotArmor != wantArmor {
		t.Errorf("re-encrypted private key = %q, want %q", gotArmor, wantArmor)
	}
	pending, err := security.InstallationSecretRotationPending(conn)
	if err != nil || pending {
		t.Fatalf("rotation marker after successful rotation = %t, %v; want false", pending, err)
	}
}

func TestRecoverInstallationSecretRotationAfterDatabaseCommit(t *testing.T) {
	conn := openTestDB(t)
	configDir := t.TempDir()
	oldSecret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatal(err)
	}
	first := &pgp.Keypair{PublicArmor: "first public", PrivateArmor: "first private"}
	if err := pgp.SaveKeypair(configDir, first, oldSecret); err != nil {
		t.Fatal(err)
	}
	if err := pgp.ArchiveCurrentKeypair(configDir, strings.Repeat("a", 40), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	first.Fingerprint = strings.Repeat("a", 40)
	active := &pgp.Keypair{PublicArmor: "active public", PrivateArmor: "active private"}
	if err := pgp.SaveKeypair(configDir, active, oldSecret); err != nil {
		t.Fatal(err)
	}
	if err := security.RotateSecret(conn, security.SecretInstallationSecret); err != nil {
		t.Fatal(err)
	}
	newSecret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatal(err)
	}

	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("create audit log manager: %v", err)
	}
	defer logMgr.Close()
	if err := recoverInstallationSecretRotation(conn, configDir, logMgr); err != nil {
		t.Fatalf("recover interrupted rotation: %v", err)
	}
	if err := recoverInstallationSecretRotation(conn, configDir, logMgr); err != nil {
		t.Fatalf("repeat completed recovery: %v", err)
	}
	loadedActive, err := pgp.LoadPrivateArmor(configDir, newSecret)
	if err != nil || loadedActive != active.PrivateArmor {
		t.Fatalf("active key after recovery = %q, err=%v", loadedActive, err)
	}
	loadedArchived, err := pgp.LoadArchivedPrivateArmor(configDir, first.Fingerprint, newSecret)
	if err != nil || loadedArchived != first.PrivateArmor {
		t.Fatalf("archived key after recovery = %q, err=%v", loadedArchived, err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatalf("read recovery audit log: %v", err)
	}
	if strings.Count(string(auditBytes), `"event":"security.installation_secret_rotated"`) != 1 {
		t.Fatalf("recovery audit event count != 1: %s", auditBytes)
	}
	pending, err := security.InstallationSecretRotationPending(conn)
	if err != nil || pending {
		t.Fatalf("rotation marker after recovery = %t, %v; want false", pending, err)
	}
}

func TestRecoverPGPRotationWritesAuditEventAtStartup(t *testing.T) {
	conn := openTestDB(t)
	configDir := t.TempDir()
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := pgp.Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := pgp.SaveKeypair(configDir, oldKey, secret); err != nil {
		t.Fatal(err)
	}
	if err := pgp.InsertRecord(conn, oldKey.Fingerprint, oldKey.CreatedAt, oldKey.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	newKey, err := pgp.Rotate("ipgaze", "security@example.com", oldKey.Entity)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgp.StageRotation(configDir, newKey, secret); err != nil {
		t.Fatal(err)
	}
	if err := pgp.CommitRotation(t.Context(), conn, newKey, oldKey.Fingerprint, oldKey.Entity, time.Now()); err != nil {
		t.Fatal(err)
	}
	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer logMgr.Close()
	if err := recoverPGPRotation(conn, configDir, logMgr, nil, "ipgaze", "security@example.com"); err != nil {
		t.Fatalf("recover PGP rotation at startup: %v", err)
	}
	if err := recoverPGPRotation(conn, configDir, logMgr, nil, "ipgaze", "security@example.com"); err != nil {
		t.Fatalf("repeat PGP startup recovery: %v", err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(auditBytes), `"event":"security.pgp_key_rotated"`) != 1 {
		t.Fatalf("PGP recovery audit event count != 1: %s", auditBytes)
	}
}

func TestRecoverPGPRotationMigratesLegacyV6Key(t *testing.T) {
	conn := openTestDB(t)
	configDir := t.TempDir()
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatal(err)
	}
	legacyKey := legacyV6PGPKeypair(t)
	if len(legacyKey.Fingerprint) != 64 {
		t.Fatalf("legacy fingerprint length = %d, want 64", len(legacyKey.Fingerprint))
	}
	if err := pgp.SaveKeypair(configDir, legacyKey, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO pgp_keypairs (fingerprint, created_at, expires_at, keyservers_published, revoked) VALUES (?, ?, ?, '{}', 0)`, strings.ToLower(legacyKey.Fingerprint), legacyKey.CreatedAt.Unix(), legacyKey.ExpiresAt.Unix()); err != nil {
		t.Fatal(err)
	}
	const privateReport = "retained report encrypted to legacy v6 key"
	body, err := pgp.EncryptFor(legacyKey.PublicArmor, []byte(privateReport))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO security_reports (tracking_id, id_window, severity, component, status, body_enc, body_alg, token_hash) VALUES ('sec_v6_migration', 1, 'high', 'api', 'received', ?, 'pgp', 'hash')`, body); err != nil {
		t.Fatal(err)
	}
	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer logMgr.Close()
	if err := recoverPGPRotation(conn, configDir, logMgr, nil, "ipgaze", "security@example.com"); err != nil {
		t.Fatalf("startup v6-to-v4 migration: %v", err)
	}
	if err := recoverPGPRotation(conn, configDir, logMgr, nil, "ipgaze", "security@example.com"); err != nil {
		t.Fatalf("repeat startup migration recovery: %v", err)
	}
	metadata, found, err := pgp.ReadRotationMetadata(conn)
	if err != nil || !found || len(metadata.Fingerprint) != 40 || metadata.Fingerprint != strings.ToUpper(metadata.Fingerprint) {
		t.Fatalf("migrated PGP metadata = %+v, found=%t, err=%v", metadata, found, err)
	}
	var oldLastRotated sql.NullInt64
	if err := conn.QueryRow(`SELECT last_rotated_at FROM pgp_keypairs WHERE UPPER(fingerprint) = UPPER(?)`, legacyKey.Fingerprint).Scan(&oldLastRotated); err != nil || !oldLastRotated.Valid {
		t.Fatalf("legacy v6 history rotation timestamp = %+v, err=%v", oldLastRotated, err)
	}
	privateArmor, err := pgp.LoadPrivateArmor(configDir, secret)
	if err != nil {
		t.Fatal(err)
	}
	activePrivate, err := pgp.ParsePrivate(privateArmor)
	if err != nil {
		t.Fatal(err)
	}
	var migratedBody []byte
	if err := conn.QueryRow(`SELECT body_enc FROM security_reports WHERE tracking_id = 'sec_v6_migration'`).Scan(&migratedBody); err != nil {
		t.Fatal(err)
	}
	decrypted, err := pgp.DecryptMessage(migratedBody, activePrivate)
	if err != nil || string(decrypted) != privateReport {
		t.Fatalf("migrated report decrypt = %q, err=%v", decrypted, err)
	}
	archivedArmor, err := pgp.LoadArchivedPrivateArmor(configDir, legacyKey.Fingerprint, secret)
	if err != nil || archivedArmor != legacyKey.PrivateArmor {
		t.Fatalf("legacy v6 key archive = %q, err=%v", archivedArmor, err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(auditBytes), `"event":"security.pgp_key_rotated"`) != 1 {
		t.Fatalf("legacy migration audit event count != 1: %s", auditBytes)
	}
}

func TestRecoverPGPRotationResumesCommittedLegacyV6Migration(t *testing.T) {
	conn := openTestDB(t)
	configDir := t.TempDir()
	secret, err := security.GetOrCreateSecret(conn, security.SecretInstallationSecret)
	if err != nil {
		t.Fatal(err)
	}
	legacyKey := legacyV6PGPKeypair(t)
	if err := pgp.SaveKeypair(configDir, legacyKey, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO pgp_keypairs (fingerprint, created_at, expires_at, keyservers_published, revoked) VALUES (?, ?, ?, '{}', 0)`, strings.ToLower(legacyKey.Fingerprint), legacyKey.CreatedAt.Unix(), legacyKey.ExpiresAt.Unix()); err != nil {
		t.Fatal(err)
	}
	newKey, err := pgp.Rotate("ipgaze", "security@example.com", legacyKey.Entity)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgp.StageRotation(configDir, newKey, secret); err != nil {
		t.Fatal(err)
	}
	if err := pgp.CommitRotation(context.Background(), conn, newKey, legacyKey.Fingerprint, legacyKey.Entity, time.Now()); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM security_pgp_key_metadata WHERE fingerprint = ?`, newKey.Fingerprint).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("committed migration marker count = %d, err=%v", pending, err)
	}
	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer logMgr.Close()
	if err := recoverPGPRotation(conn, configDir, logMgr, nil, "ipgaze", "security@example.com"); err != nil {
		t.Fatalf("resume committed v6 migration: %v", err)
	}
	activeArmor, err := pgp.LoadPrivateArmor(configDir, secret)
	if err != nil || activeArmor != newKey.PrivateArmor {
		t.Fatalf("resumed active key = %q, err=%v", activeArmor, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, pgp.SecurityDirName, "pgp.priv.asc.enc.new")); !os.IsNotExist(err) {
		t.Fatalf("staged private key remains after recovery: %v", err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(auditBytes), `"event":"security.pgp_key_rotated"`) != 1 {
		t.Fatalf("resumed migration audit event count != 1: %s", auditBytes)
	}
}

// TestRotateEncryptionKey_RotatesAndPersists covers the encryption_key branch
// of `--maintenance secret rotate` (AI.md PART 11 "Secret Rotation"): the key
// must change, the previous key must be wrapped in the database, and the
// replacement must be activated from secrets.yml.
func TestRotateEncryptionKey_RotatesAndPersists(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := config.LoadConfigFromFile(configPath)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}

	oldKey := make([]byte, 32)
	oldKeyB64 := base64.StdEncoding.EncodeToString(oldKey)
	cfg.Security.EncryptionKey = oldKeyB64

	conn := openTestDB(t)
	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("create audit log manager: %v", err)
	}
	defer logMgr.Close()
	rotateEncryptionKey(conn, t.TempDir(), cfg, logMgr)
	auditBytes, err := os.ReadFile(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatalf("read rotation audit log: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"event":"security.encryption_key_rotated"`) {
		t.Fatalf("rotation audit event missing: %s", auditBytes)
	}

	if cfg.Security.EncryptionKey == oldKeyB64 {
		t.Fatal("encryption_key did not change after rotation")
	}
	var wrappedPrevious, previousUntil string
	if err := conn.QueryRow(`SELECT value FROM app_secrets WHERE name = 'encryption_key_previous'`).Scan(&wrappedPrevious); err != nil {
		t.Fatalf("read wrapped previous key: %v", err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(wrappedPrevious)
	if err != nil {
		t.Fatalf("decode wrapped previous key: %v", err)
	}
	newKey, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil {
		t.Fatalf("decode new key: %v", err)
	}
	previous, err := security.DecryptWithSecret(newKey, wrapped, "app-secrets:encryption_key_previous")
	if err != nil || base64.StdEncoding.EncodeToString(previous) != oldKeyB64 {
		t.Fatalf("wrapped previous key could not be recovered: %v", err)
	}
	if err := conn.QueryRow(`SELECT value FROM app_secrets WHERE name = 'encryption_key_previous_until'`).Scan(&previousUntil); err != nil {
		t.Fatalf("read previous key expiry: %v", err)
	}
	deadline, err := time.Parse(time.RFC3339Nano, previousUntil)
	if err != nil || !deadline.After(time.Now()) {
		t.Errorf("previous key expiry = %q, want a future timestamp", previousUntil)
	}

	reloaded, err := config.LoadConfigFromFile(configPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if reloaded.Security.EncryptionKey != cfg.Security.EncryptionKey {
		t.Error("rotated encryption_key was not persisted to secrets.yml")
	}
	serverContents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverContents), "encryption_key") || strings.Contains(string(serverContents), oldKeyB64) {
		t.Error("server.yml contains encryption-key rotation data")
	}
}

func TestFinishStagedEncryptionKeyRotationAuditsStartupResume(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := config.LoadConfigFromFile(configPath)
	if err != nil {
		t.Fatalf("LoadConfigFromFile: %v", err)
	}
	oldKey := make([]byte, 32)
	newKey := bytes.Repeat([]byte{9}, 32)
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(oldKey)
	newKeyB64 := base64.StdEncoding.EncodeToString(newKey)
	if err := config.StageEncryptionKeyRotation(newKeyB64, "2"); err != nil {
		t.Fatalf("stage startup rotation: %v", err)
	}

	conn := openTestDB(t)
	auditDir := t.TempDir()
	logMgr, err := applog.NewManager(auditDir, applog.DefaultConfig())
	if err != nil {
		t.Fatalf("create audit log manager: %v", err)
	}
	defer logMgr.Close()
	if err := finishStagedEncryptionKeyRotation(conn, cfg, newKeyB64, "2", logMgr); err != nil {
		t.Fatalf("resume staged rotation: %v", err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatalf("read rotation audit log: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"event":"security.encryption_key_rotated"`) {
		t.Fatalf("startup-resumed rotation audit event missing: %s", auditBytes)
	}
	if cfg.Security.EncryptionKey != newKeyB64 {
		t.Fatal("startup-resumed rotation did not activate the staged key")
	}
}

func TestSecurityReportMaintenanceHelpers(t *testing.T) {
	handleSecurityMaintenance([]string{"help"}, "", "", nil)
	id, status, comment, date, cve, severity, err := parseSecurityReportUpdateArgs([]string{"sec_test", "--status", "disclosed", "--disclosure-date", "2027-02-03", "--comment", "Fix released", "--cve", "CVE-2026-12345", "--severity", "critical"})
	if err != nil || id != "sec_test" || status == nil || *status != "disclosed" || comment == nil || *comment != "Fix released" || date == nil || date.Format("2006-01-02") != "2027-02-03" || cve == nil || *cve != "CVE-2026-12345" || severity == nil || *severity != "critical" {
		t.Fatalf("parsed update args = (%q, %v, %v, %v, %v, %v, %v)", id, status, comment, date, cve, severity, err)
	}
	if _, _, _, _, _, _, err := parseSecurityReportUpdateArgs([]string{"sec_test"}); err == nil {
		t.Fatal("update without fields was accepted")
	}
	if _, _, _, _, _, _, err := parseSecurityReportUpdateArgs([]string{"sec_test", "--cve", "CVE-26-1"}); err == nil {
		t.Fatal("malformed CVE was accepted")
	}
	if filter, err := parseSecurityListArgs([]string{"--status", "triaged"}); err != nil || filter != "triaged" {
		t.Fatalf("status filter = %q, %v; want triaged", filter, err)
	}

	conn := openTestDB(t)
	if err := security.StoreSecurityReport(conn, security.SecurityReportMetadata{
		TrackingID: "sec_list", Ciphertext: []byte("encrypted private report"), Encryption: "aes-256-gcm",
		Severity: "high", AffectedComponent: "api", AccessTokenHash: "hash",
	}); err != nil {
		t.Fatal(err)
	}
	legacyCreated := time.Date(2023, time.November, 14, 22, 13, 20, 0, time.UTC).Unix()
	if _, err := conn.Exec(`UPDATE security_reports SET created_at = ?, updated_at = ? WHERE tracking_id = ?`, legacyCreated, legacyCreated+10, "sec_list"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := listSecurityReports(conn, &output, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "sec_list") || !strings.Contains(strings.ToLower(output.String()), "received") || strings.Contains(output.String(), "encrypted private report") {
		t.Errorf("security report list exposed unexpected data: %q", output.String())
	}
	var details bytes.Buffer
	if err := showSecurityReport(conn, &details, "sec_list"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details.String(), "Tracking ID: sec_list") || strings.Contains(details.String(), "encrypted private report") {
		t.Errorf("security report show exposed unexpected data: %q", details.String())
	}
	newComment := "Investigating fix"
	oldStatus, newStatus, err := security.UpdateSecurityReport(conn, "sec_list", nil, &newComment, nil, time.Now())
	if err != nil || oldStatus != "received" || newStatus != "received" {
		t.Fatalf("comment update status = %q → %q, %v", oldStatus, newStatus, err)
	}
}

func TestMaintenanceOperatorIP(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "2001:db8::1 43210 22")
	t.Setenv("SSH_CLIENT", "192.0.2.44 43210 22")
	if got := maintenanceOperatorIP(); got != "2001:db8::1" {
		t.Errorf("maintenanceOperatorIP() = %q, want SSH client address", got)
	}
	t.Setenv("SSH_CONNECTION", "")
	if got := maintenanceOperatorIP(); got != "192.0.2.44" {
		t.Errorf("maintenanceOperatorIP() fallback = %q, want SSH_CLIENT address", got)
	}
	t.Setenv("SSH_CLIENT", "")
	if got := maintenanceOperatorIP(); got != "127.0.0.1" {
		t.Errorf("maintenanceOperatorIP() local = %q, want loopback", got)
	}
}

func TestPgpExportMarkerPath_JoinsConfigDir(t *testing.T) {
	got := pgpExportMarkerPath("/etc/ipgaze")
	want := filepath.Join("/etc/ipgaze", "security", ".private_key_export_at")
	if got != want {
		t.Errorf("pgpExportMarkerPath = %q, want %q", got, want)
	}
}

func TestPgpExportRateLimitRemaining_NoMarker(t *testing.T) {
	if remaining := pgpExportRateLimitRemaining(t.TempDir()); remaining != 0 {
		t.Errorf("remaining = %v, want 0 when no marker exists", remaining)
	}
}

func TestPgpMarkExportTimestamp_ThenRateLimited(t *testing.T) {
	configDir := t.TempDir()

	pgpMarkExportTimestamp(configDir)

	if _, err := os.Stat(pgpExportMarkerPath(configDir)); err != nil {
		t.Fatalf("marker file was not created: %v", err)
	}

	remaining := pgpExportRateLimitRemaining(configDir)
	if remaining <= 0 || remaining > time.Hour {
		t.Errorf("remaining = %v, want between 0 and 1h just after marking", remaining)
	}
}

func TestOldRecFingerprint(t *testing.T) {
	if got := oldRecFingerprint(nil); got != "" {
		t.Errorf("oldRecFingerprint(nil) = %q, want empty string", got)
	}
	rec := &pgp.Record{Fingerprint: "ABCD1234"}
	if got := oldRecFingerprint(rec); got != "ABCD1234" {
		t.Errorf("oldRecFingerprint = %q, want %q", got, "ABCD1234")
	}
}

func TestGenerateOperatorToken_UniqueAndPrefixed(t *testing.T) {
	tok1, err := generateOperatorToken()
	if err != nil {
		t.Fatalf("generateOperatorToken: %v", err)
	}
	if !strings.HasPrefix(tok1, "adm_") {
		t.Errorf("token %q missing adm_ prefix", tok1)
	}
	tok2, err := generateOperatorToken()
	if err != nil {
		t.Fatalf("generateOperatorToken: %v", err)
	}
	if tok1 == tok2 {
		t.Error("two generated tokens were identical")
	}
	metricsToken, err := generateTokenWithPrefix("mtr")
	if err != nil {
		t.Fatalf("generateTokenWithPrefix: %v", err)
	}
	if !strings.HasPrefix(metricsToken, "mtr_") {
		t.Errorf("metrics token %q missing mtr_ prefix", metricsToken)
	}
}

func TestParseEmailTestArgs_DefaultAndExplicitRecipients(t *testing.T) {
	options, err := parseEmailTestArgs([]string{"test"}, "operator@example.test", "en")
	if err != nil {
		t.Fatal(err)
	}
	if options.recipient != "operator@example.test" || options.dryRun {
		t.Fatalf("options = %#v", options)
	}
	options, err = parseEmailTestArgs([]string{"test", "--to", "other@example.test", "--dry-run"}, "", "en")
	if err != nil {
		t.Fatal(err)
	}
	if options.recipient != "other@example.test" || !options.dryRun {
		t.Fatalf("options = %#v", options)
	}
}

func TestParseEmailTestArgs_RequiresRecipientForSend(t *testing.T) {
	if _, err := parseEmailTestArgs([]string{"test"}, "", "en"); err == nil {
		t.Fatal("missing recipient accepted")
	}
	if _, err := parseEmailTestArgs([]string{"test", "--to", "bad address"}, "", "en"); err == nil {
		t.Fatal("invalid recipient accepted")
	}
}

func TestParseEmailTestArgs_RejectsUnknownOperation(t *testing.T) {
	if _, err := parseEmailTestArgs([]string{"send"}, "operator@example.test", "en"); err == nil {
		t.Fatal("unknown operation accepted")
	}
}

func TestEmailTestSampleVariablesUsesConfiguredIdentity(t *testing.T) {
	t.Setenv("DOMAIN", "ips.example.com")
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Title = "Test IPGaze"
	cfg.Server.FQDN = "reference-only.example.test"
	cfg.Server.SSL.Enabled = true
	cfg.Notify.Email.ReplyTo = "ops@example.test"
	variables := emailTestSampleVariables(cfg)
	if variables["app_name"] != "Test IPGaze" || variables["app_url"] != "https://ips.example.com" || variables["notification_reply_to"] != "ops@example.test" {
		t.Fatalf("sample variables = %#v", variables)
	}
}

func TestBackupTestSkippedReportsEachDependentCheck(t *testing.T) {
	out := captureStdout(func() {
		reportBackupTestSkipped("archive decryption failed", "Manifest", "Manifest checksums", "PGP fingerprint match")
	})
	for _, expected := range []string{
		"Manifest: NOT CHECKED (archive decryption failed)",
		"Manifest checksums: NOT CHECKED (archive decryption failed)",
		"PGP fingerprint match: NOT CHECKED (archive decryption failed)",
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("backup test skip report missing %q: %q", expected, out)
		}
	}
}

func TestMaintenanceDatabaseEmptyReadOnly(t *testing.T) {
	dirs := paths.Directories{DB: t.TempDir()}
	cfg := config.DefaultConfig()
	if !maintenanceDatabaseEmptyReadOnly(cfg, dirs) {
		t.Fatal("missing SQLite database should be a first run")
	}
	store, err := db.NewDB(&cfg.Database, dirs.DB)
	if err != nil {
		t.Fatalf("db.NewDB(): %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	if !maintenanceDatabaseEmptyReadOnly(cfg, dirs) {
		t.Fatal("empty initialized database should be a first run")
	}
	store, err = db.NewDB(&cfg.Database, dirs.DB)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	if _, err := store.Exec(`INSERT INTO owners(id) VALUES ('owner-a')`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close populated database: %v", err)
	}
	if maintenanceDatabaseEmptyReadOnly(cfg, dirs) {
		t.Fatal("database with an owner should not be considered a first run")
	}
}
