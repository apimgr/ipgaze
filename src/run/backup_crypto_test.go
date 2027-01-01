package run

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/pgp"
	"github.com/apimgr/ipgaze/src/security"
	"gopkg.in/yaml.v3"
)

func stagedBackupPath(t *testing.T, root, logicalPath string) string {
	t.Helper()
	path, err := backupTempPath(root, logicalPath)
	if err != nil {
		t.Fatalf("map staged backup path %q: %v", logicalPath, err)
	}
	return path
}

func TestRestoreBackupTypeRequiresCurrentManifestType(t *testing.T) {
	if got := restoreBackupType(map[string]interface{}{"type": "full"}); got != "full" {
		t.Fatalf("restoreBackupType() = %q, want full", got)
	}
	if got := restoreBackupType(map[string]interface{}{"type": "incremental"}); got != "incremental" {
		t.Fatalf("restoreBackupType() = %q, want incremental", got)
	}
	if got := restoreBackupType(map[string]interface{}{"version": 1}); got != "" {
		t.Fatalf("restoreBackupType() = %q, want empty for a manifest without its required type", got)
	}
}

func TestBackupVersionMismatch(t *testing.T) {
	if version, mismatch := backupVersionMismatch(map[string]interface{}{"app_version": "1.2.3"}, "1.2.3"); mismatch || version != "" {
		t.Fatalf("matching versions = %q, %t; want empty, false", version, mismatch)
	}
	if version, mismatch := backupVersionMismatch(map[string]interface{}{"app_version": "1.2.2"}, "1.2.3"); !mismatch || version != "1.2.2" {
		t.Fatalf("different versions = %q, %t; want 1.2.2, true", version, mismatch)
	}
	if version, mismatch := backupVersionMismatch(map[string]interface{}{"version": "1.2.2"}, "1.2.3"); mismatch || version != "" {
		t.Fatalf("legacy manifest versions = %q, %t; want empty, false", version, mismatch)
	}
}

// maliciousTarGz builds an in-memory tar.gz with a single entry whose name
// is a path-traversal attempt, to exercise extractBackupArchive's zip-slip guard.
func maliciousTarGz(t *testing.T, entryName string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	content := []byte("evil payload")
	if err := tw.WriteHeader(&tar.Header{Name: entryName, Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("write content: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func TestEncryptDecryptBackupArchive_RoundTrip(t *testing.T) {
	plaintext := []byte("this is a fake tar.gz archive payload")
	enc, err := encryptBackupArchive(plaintext, "correct-password")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if len(enc) <= backupSaltLen+backupNonceLen {
		t.Fatalf("encrypted output too short: %d bytes", len(enc))
	}
	dec, err := decryptBackupArchive(enc, "correct-password")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(dec) != string(plaintext) {
		t.Fatalf("round-trip mismatch: got %q want %q", dec, plaintext)
	}
}

func TestInspectBackupBaseForIncrementalClassifiesPasswordAndCorruption(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	dbDir := filepath.Join(root, "db")
	for _, dir := range []string{configDir, dataDir, dbDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir, sourceDriver: "sqlite"}
	archive, err := buildBackupArchiveFromFiles(map[string]interface{}{}, layout, []backupFileRecord{
		backupRecord("app_secrets.json", []byte("[]")),
		backupRecord("server.yml", []byte("server: {}\n")),
	})
	if err != nil {
		t.Fatalf("build base archive: %v", err)
	}
	writeEncryptedBase := func(name string, content []byte) string {
		t.Helper()
		encoded, err := encryptBackupArchive(content, "old-password")
		if err != nil {
			t.Fatalf("encrypt base: %v", err)
		}
		path := filepath.Join(root, name+".tar.gz.enc")
		if err := os.WriteFile(path, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	validPath := writeEncryptedBase("valid", archive)
	if ok, reason := inspectBackupBaseForIncremental(validPath, "old-password", layout); !ok || reason != "" {
		t.Fatalf("matching base inspection = (%v, %q), want (true, empty)", ok, reason)
	}
	if ok, reason := inspectBackupBaseForIncremental(validPath, "new-password", layout); ok || reason != "password_changed" {
		t.Fatalf("changed-password base inspection = (%v, %q), want (false, password_changed)", ok, reason)
	}

	corruptHeaderPath := filepath.Join(root, "bad-header.tar.gz.enc")
	if err := os.WriteFile(corruptHeaderPath, []byte("not a backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, reason := inspectBackupBaseForIncremental(corruptHeaderPath, "old-password", layout); ok || reason != "corrupt_base" {
		t.Fatalf("malformed-header inspection = (%v, %q), want (false, corrupt_base)", ok, reason)
	}

	corruptPayload, err := encryptBackupArchive(archive, "old-password")
	if err != nil {
		t.Fatalf("encrypt corrupt-payload fixture: %v", err)
	}
	corruptPayload[len(corruptPayload)-1] ^= 0xff
	corruptPayloadPath := filepath.Join(root, "bad-payload.tar.gz.enc")
	if err := os.WriteFile(corruptPayloadPath, corruptPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, reason := inspectBackupBaseForIncremental(corruptPayloadPath, "old-password", layout); ok || reason != "corrupt_base" {
		t.Fatalf("corrupt-payload inspection = (%v, %q), want (false, corrupt_base)", ok, reason)
	}
}

func TestCanonicalBackupSHA256SortsFileRecords(t *testing.T) {
	first := backupRecord("z-last.txt", []byte("last"))
	second := backupRecord("a-first.txt", []byte("first"))
	got := checksumBackupFiles([]backupFileRecord{first, second})
	if reordered := checksumBackupFiles([]backupFileRecord{second, first}); reordered != got {
		t.Fatalf("file ordering changed canonical sha256: %q != %q", got, reordered)
	}
	firstDigest := sha256.Sum256(first.data)
	secondDigest := sha256.Sum256(second.data)
	canonicalLines := hex.EncodeToString(secondDigest[:]) + "  a-first.txt\n" + hex.EncodeToString(firstDigest[:]) + "  z-last.txt\n"
	expected := sha256.Sum256([]byte(canonicalLines))
	if got != hex.EncodeToString(expected[:]) {
		t.Fatalf("canonical sha256 = %q, want %q", got, hex.EncodeToString(expected[:]))
	}
}

func TestFullBackupSHA256DetectsContentTampering(t *testing.T) {
	archive, err := buildBackupArchiveFromFiles(map[string]interface{}{}, backupArchiveLayout{}, []backupFileRecord{
		backupRecord("config/server.yml", []byte("port: 8080\n")),
	})
	if err != nil {
		t.Fatalf("build full archive: %v", err)
	}
	manifest, err := readBackupManifest(archive)
	if err != nil {
		t.Fatalf("read full manifest: %v", err)
	}
	files, err := readBackupArchiveFiles(archive)
	if err != nil {
		t.Fatalf("read full files: %v", err)
	}
	want, _ := manifest["sha256"].(string)
	if got := checksumBackupFiles(files); got != want {
		t.Fatalf("full manifest sha256 = %q, recomputed %q", want, got)
	}
	files[0] = backupRecord(files[0].Path, []byte("port: 9090\n"))
	if got := checksumBackupFiles(files); got == want {
		t.Fatal("full checksum did not change after content tampering")
	}
}

func TestEncryptBackupArchive_EmptyPassword(t *testing.T) {
	if _, err := encryptBackupArchive([]byte("data"), ""); err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestDecryptBackupArchive_WrongPassword(t *testing.T) {
	enc, err := encryptBackupArchive([]byte("secret data"), "right-password")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := decryptBackupArchive(enc, "wrong-password"); err == nil {
		t.Fatal("expected error decrypting with wrong password")
	}
	if _, err := decryptBackupPayload("backup.tar.gz.enc", enc, "wrong-password"); !errors.Is(err, errBackupPasswordMismatch) {
		t.Fatalf("decryptBackupPayload error = %v, want password_mismatch", err)
	}
}

func TestDecryptBackupArchive_EmptyPassword(t *testing.T) {
	enc, err := encryptBackupArchive([]byte("secret data"), "right-password")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := decryptBackupArchive(enc, ""); err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestDecryptBackupArchive_TooShort(t *testing.T) {
	if _, err := decryptBackupArchive([]byte("short"), "password"); err == nil {
		t.Fatal("expected error for too-short input")
	}
}

func TestDecryptBackupArchive_CorruptedCiphertext(t *testing.T) {
	enc, err := encryptBackupArchive([]byte("secret data"), "right-password")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	enc[len(enc)-1] ^= 0xFF
	if _, err := decryptBackupArchive(enc, "right-password"); err == nil {
		t.Fatal("expected error for corrupted ciphertext")
	}
}

func TestDeriveBackupKey_DeterministicAndLength(t *testing.T) {
	salt := []byte("0123456789abcdef")
	k1 := deriveBackupKey("password", salt)
	k2 := deriveBackupKey("password", salt)
	if len(k1) != backupKeyLen {
		t.Fatalf("key length = %d, want %d", len(k1), backupKeyLen)
	}
	if string(k1) != string(k2) {
		t.Fatal("derived key not deterministic for same password/salt")
	}
	k3 := deriveBackupKey("different", salt)
	if string(k1) == string(k3) {
		t.Fatal("different passwords produced the same key")
	}
}

func TestPromptBackupPassword_NonTerminal(t *testing.T) {
	if _, err := promptBackupPassword("Password: "); err == nil {
		t.Fatal("expected error when stdin is not a terminal")
	}
}

func TestBackupPasswordFromEnvOrPrompt(t *testing.T) {
	t.Setenv("IPGAZE_BACKUP_PASSWORD", "archive-secret")
	password, err := backupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD", "unused prompt")
	if err != nil || password != "archive-secret" {
		t.Fatalf("password = %q, err = %v", password, err)
	}
	t.Setenv("IPGAZE_BACKUP_PASSWORD", "")
	if _, err := backupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD", "unused prompt"); err == nil {
		t.Fatal("empty configured archive password was accepted")
	}
}

func TestNewBackupPasswordFromEnvOrPrompt(t *testing.T) {
	t.Setenv("IPGAZE_BACKUP_PASSWORD_NEW", "new-secret")
	password, err := newBackupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD_NEW", nil)
	if err != nil || password != "new-secret" {
		t.Fatalf("password = %q, err = %v", password, err)
	}
	t.Setenv("IPGAZE_BACKUP_PASSWORD_NEW", "")
	if _, err := newBackupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD_NEW", nil); err == nil {
		t.Fatal("empty new password was accepted")
	}
	t.Setenv("IPGAZE_BACKUP_PASSWORD_NEW", "")
	if err := os.Unsetenv("IPGAZE_BACKUP_PASSWORD_NEW"); err != nil {
		t.Fatal(err)
	}
	responses := []string{"new-secret", "new-secret"}
	prompt := func(string) (string, error) {
		response := responses[0]
		responses = responses[1:]
		return response, nil
	}
	password, err = newBackupPasswordFromEnvOrPrompt("IPGAZE_BACKUP_PASSWORD_NEW", prompt)
	if err != nil || password != "new-secret" || len(responses) != 0 {
		t.Fatalf("prompted password = %q, remaining responses=%d, err=%v", password, len(responses), err)
	}
}

func TestResolveBackupEncryptionPassword_NilConfig(t *testing.T) {
	pw, err := resolveBackupEncryptionPassword(nil, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pw != "" {
		t.Fatalf("expected empty password, got %q", pw)
	}
}

func TestResolveBackupEncryptionPassword_Default(t *testing.T) {
	cfg := config.DefaultConfig()
	pw, err := resolveBackupEncryptionPassword(cfg, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pw != "" {
		t.Fatalf("expected unencrypted default, got password %q", pw)
	}
}

func TestResolveBackupEncryptionPassword_ConfiguredNonInteractive(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Backup.Encryption.Enabled = true
	cfg.Backup.Encryption.Password = "configured-pw"
	pw, err := resolveBackupEncryptionPassword(cfg, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pw != "configured-pw" {
		t.Fatalf("password = %q, want configured-pw", pw)
	}
}

func TestResolveBackupEncryptionPassword_UnreadableIsDistinct(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Backup.Encryption.Password = "enc:v1:invalid"
	if _, err := resolveBackupEncryptionPassword(cfg, false); !errors.Is(err, config.ErrBackupPasswordUnreadable) {
		t.Fatalf("error = %v, want ErrBackupPasswordUnreadable", err)
	}
}

func TestResolveBackupEncryptionPassword_EnabledIsDerived(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Backup.Encryption.Enabled = true
	if password, err := resolveBackupEncryptionPassword(cfg, false); err != nil || password != "" {
		t.Fatalf("password = %q, err = %v; read-only enabled state must be derived from password", password, err)
	}
}

func TestResolveBackupEncryptionPassword_ComplianceBlocksUnencrypted(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Compliance.GDPR = true
	if _, err := resolveBackupEncryptionPassword(cfg, false); err == nil {
		t.Fatal("expected compliance mode to block unencrypted backups")
	}
}

func TestResolveBackupEncryptionPassword_StandardRequiresEncryption(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Compliance.GDPR = true
	if _, err := resolveBackupEncryptionPassword(cfg, false); err == nil {
		t.Fatal("expected an enabled standard to block unencrypted backups")
	}
}

func TestResolveBackupEncryptionPassword_ComplianceWithPasswordConfigured(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Compliance.GDPR = true
	cfg.Backup.Encryption.Enabled = true
	cfg.Backup.Encryption.Password = "compliance-pw"
	pw, err := resolveBackupEncryptionPassword(cfg, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pw != "compliance-pw" {
		t.Fatalf("password = %q, want compliance-pw", pw)
	}
}

func TestBuildAndExtractBackupArchive_RoundTrip(t *testing.T) {
	srcDir := t.TempDir()
	configDir := filepath.Join(srcDir, "config")
	dataDir := filepath.Join(srcDir, "data")
	dbDir := filepath.Join(srcDir, "db")
	if err := os.MkdirAll(filepath.Join(configDir, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "security"), 0o700); err != nil {
		t.Fatalf("mkdir security: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatalf("mkdir server.d: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir db: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "10-extra.yml"), []byte("extra: true\n"), 0o600); err != nil {
		t.Fatalf("write config drop-in: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "sub", "nested.yml"), []byte("nested: true\n"), 0o600); err != nil {
		t.Fatalf("write nested config file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "server.db"), []byte("fake db content"), 0o600); err != nil {
		t.Fatalf("write db file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "extra.dat"), []byte("data payload"), 0o600); err != nil {
		t.Fatalf("write data file: %v", err)
	}

	layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir, includeSSL: false, includeData: true}
	manifest := map[string]interface{}{"encrypted": false}
	archive, err := buildBackupArchive(manifest, layout)
	if err != nil {
		t.Fatalf("buildBackupArchive: %v", err)
	}
	if len(archive) == 0 {
		t.Fatal("archive is empty")
	}

	destDir := t.TempDir()
	if err := extractBackupArchive(archive, destDir); err != nil {
		t.Fatalf("extractBackupArchive: %v", err)
	}

	gotManifestBytes, err := os.ReadFile(stagedBackupPath(t, destDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read extracted manifest: %v", err)
	}
	var gotManifest map[string]interface{}
	if err := json.Unmarshal(gotManifestBytes, &gotManifest); err != nil {
		t.Fatalf("parse extracted manifest: %v", err)
	}
	if gotManifest["encrypted"] != false {
		t.Fatalf("manifest encrypted field mismatch: %v", gotManifest["encrypted"])
	}
	contents, _ := gotManifest["contents"].([]interface{})
	if len(contents) == 0 {
		t.Fatal("manifest contents missing/empty")
	}
	var hasData, hasDropIns bool
	for _, c := range contents {
		if c == "data/" {
			hasData = true
		}
		if c == "server.d/" {
			hasDropIns = true
		}
		if c == "ssl/" {
			t.Fatalf("manifest contents should not list ssl/ when includeSSL is false: %v", contents)
		}
	}
	if !hasData {
		t.Fatalf("manifest contents missing data/ when includeData is true: %v", contents)
	}
	if !hasDropIns {
		t.Fatalf("manifest contents missing server.d/ directory: %v", contents)
	}
	checksum, _ := gotManifest["sha256"].(string)
	if len(checksum) != 64 {
		t.Fatalf("manifest sha256 missing or malformed: %q", checksum)
	}
	if _, exists := gotManifest["checksum"]; exists {
		t.Fatal("manifest contains the noncanonical checksum alias")
	}
	wantChecksum, err := computeBackupContentChecksum(layout)
	if err != nil {
		t.Fatalf("computeBackupContentChecksum: %v", err)
	}
	if checksum != wantChecksum {
		t.Fatalf("manifest checksum = %q, want %q", checksum, wantChecksum)
	}

	gotServerYML, err := os.ReadFile(stagedBackupPath(t, destDir, "config/server.yml"))
	if err != nil {
		t.Fatalf("read extracted server.yml: %v", err)
	}
	if string(gotServerYML) != "port: 8080\n" {
		t.Fatalf("server.yml mismatch: %q", gotServerYML)
	}
	gotDropIn, err := os.ReadFile(stagedBackupPath(t, destDir, "config/server.d/10-extra.yml"))
	if err != nil {
		t.Fatalf("read extracted drop-in: %v", err)
	}
	if string(gotDropIn) != "extra: true\n" {
		t.Fatalf("drop-in mismatch: %q", gotDropIn)
	}

	if _, err := os.Stat(stagedBackupPath(t, destDir, "config/sub/nested.yml")); !os.IsNotExist(err) {
		t.Fatalf("unlisted nested config was included or could not be checked: %v", err)
	}

	gotDB, err := os.ReadFile(stagedBackupPath(t, destDir, "db/server.db"))
	if err != nil {
		t.Fatalf("read extracted db file: %v", err)
	}
	if string(gotDB) != "fake db content" {
		t.Fatalf("db content mismatch: %q", gotDB)
	}

	gotData, err := os.ReadFile(stagedBackupPath(t, destDir, "data/extra.dat"))
	if err != nil {
		t.Fatalf("read extracted data file: %v", err)
	}
	if string(gotData) != "data payload" {
		t.Fatalf("data content mismatch: %q", gotData)
	}
}

func TestBuildIncrementalBackupArchive_CumulativeDiffAndRestore(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dbDir := filepath.Join(root, "db")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverYML := filepath.Join(configDir, "server.yml")
	removedPath := filepath.Join(configDir, "server.d", "obsolete.yml")
	dbFile := filepath.Join(dbDir, "server.db")
	for path, content := range map[string]string{
		serverYML:   "version: one\n",
		removedPath: "remove me\n",
		dbFile:      "base database\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	layout := backupArchiveLayout{configDir: configDir, dbDir: dbDir}
	baseArchive, err := buildBackupArchive(map[string]interface{}{}, layout)
	if err != nil {
		t.Fatalf("build base: %v", err)
	}
	basePath := filepath.Join(root, "ipgaze_backup_2026-01-01.tar.gz")
	if err := os.WriteFile(basePath, baseArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverYML, []byte("version: two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "new.yml"), []byte("new: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(removedPath); err != nil {
		t.Fatal(err)
	}
	current, err := collectBackupFiles(layout)
	if err != nil {
		t.Fatal(err)
	}
	baseManifest, err := readBackupManifest(baseArchive)
	if err != nil {
		t.Fatal(err)
	}
	baseDigest, _ := baseManifest["sha256"].(string)
	incremental, err := buildIncrementalBackupArchiveFromFiles(
		map[string]interface{}{},
		current,
		baseArchive,
		filepath.Base(basePath),
		baseDigest,
		layout,
	)
	if err != nil {
		t.Fatalf("build incremental: %v", err)
	}
	manifest, err := readBackupManifest(incremental)
	if err != nil {
		t.Fatalf("read incremental manifest: %v", err)
	}
	if got := manifest["type"]; got != "incremental" {
		t.Fatalf("type = %v, want incremental", got)
	}
	if got := manifest["base_backup"]; got != filepath.Base(basePath) {
		t.Fatalf("base_backup = %v, want %s", got, filepath.Base(basePath))
	}
	deleted, ok := manifest["deleted"].([]interface{})
	if !ok || len(deleted) != 1 || deleted[0] != "config/server.d/obsolete.yml" {
		t.Fatalf("deleted = %#v, want obsolete config file", manifest["deleted"])
	}
	changedFiles, err := readBackupArchiveFiles(incremental)
	if err != nil {
		t.Fatal(err)
	}
	if len(changedFiles) != 2 {
		t.Fatalf("incremental file count = %d, want changed config and new file", len(changedFiles))
	}
	incrementalDigest, _ := manifest["sha256"].(string)
	if got := checksumBackupFiles(changedFiles); got != incrementalDigest {
		t.Fatalf("incremental manifest sha256 = %q, recomputed %q", incrementalDigest, got)
	}
	if got := manifest["base_sha256"]; got != baseDigest {
		t.Fatalf("incremental base_sha256 = %#v, want base manifest sha256 %q", got, baseDigest)
	}
	tamperedFiles := append([]backupFileRecord(nil), changedFiles...)
	tamperedFiles[0] = backupRecord(tamperedFiles[0].Path, []byte("tampered content"))
	if got := checksumBackupFiles(tamperedFiles); got == incrementalDigest {
		t.Fatal("incremental checksum did not change after content tampering")
	}

	restoreDir := t.TempDir()
	if err := extractBackupArchive(baseArchive, restoreDir); err != nil {
		t.Fatalf("extract base: %v", err)
	}
	if err := extractBackupArchive(incremental, restoreDir); err != nil {
		t.Fatalf("extract incremental: %v", err)
	}
	if err := applyBackupDeletions(restoreDir, manifest["deleted"]); err != nil {
		t.Fatalf("apply deletions: %v", err)
	}
	got, err := os.ReadFile(stagedBackupPath(t, restoreDir, "config/server.yml"))
	if err != nil || string(got) != "version: two\n" {
		t.Fatalf("restored config = %q, err=%v", got, err)
	}
	if _, err := os.Stat(stagedBackupPath(t, restoreDir, "config/obsolete.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted file remains after restore: err=%v", err)
	}
	got, err = os.ReadFile(stagedBackupPath(t, restoreDir, "db/server.db"))
	if err != nil || string(got) != "base database\n" {
		t.Fatalf("unchanged database = %q, err=%v", got, err)
	}
}

func TestBuildBackupArchive_DefaultExcludesSSLAndData(t *testing.T) {
	srcDir := t.TempDir()
	configDir := filepath.Join(srcDir, "config")
	dataDir := filepath.Join(srcDir, "data")
	dbDir := filepath.Join(srcDir, "db")
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatalf("mkdir ssl: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir db: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "key.pem"), []byte("private key material"), 0o600); err != nil {
		t.Fatalf("write ssl key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "secret.dat"), []byte("sensitive data"), 0o600); err != nil {
		t.Fatalf("write data file: %v", err)
	}

	layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir}
	manifest := map[string]interface{}{"encrypted": false}
	archive, err := buildBackupArchive(manifest, layout)
	if err != nil {
		t.Fatalf("buildBackupArchive: %v", err)
	}

	destDir := t.TempDir()
	if err := extractBackupArchive(archive, destDir); err != nil {
		t.Fatalf("extractBackupArchive: %v", err)
	}

	if _, err := os.Stat(stagedBackupPath(t, destDir, "config/ssl/key.pem")); err == nil {
		t.Fatal("ssl/ was included in the archive despite includeSSL=false")
	}
	if _, err := os.Stat(filepath.Join(destDir, "data")); err == nil {
		t.Fatal("data/ was included in the archive despite includeData=false")
	}

	gotManifestBytes, err := os.ReadFile(stagedBackupPath(t, destDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read extracted manifest: %v", err)
	}
	var gotManifest map[string]interface{}
	if err := json.Unmarshal(gotManifestBytes, &gotManifest); err != nil {
		t.Fatalf("parse extracted manifest: %v", err)
	}
	contents, _ := gotManifest["contents"].([]interface{})
	for _, c := range contents {
		if c == "ssl/" || c == "data/" {
			t.Fatalf("manifest contents should not list %v by default: %v", c, contents)
		}
	}
}

func TestBuildBackupArchive_IncludeSSLOnly(t *testing.T) {
	srcDir := t.TempDir()
	configDir := filepath.Join(srcDir, "config")
	dataDir := filepath.Join(srcDir, "data")
	dbDir := filepath.Join(srcDir, "db")
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatalf("mkdir ssl: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "key.pem"), []byte("private key material"), 0o600); err != nil {
		t.Fatalf("write ssl key: %v", err)
	}

	layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: dbDir, includeSSL: true}
	manifest := map[string]interface{}{"encrypted": false}
	archive, err := buildBackupArchive(manifest, layout)
	if err != nil {
		t.Fatalf("buildBackupArchive: %v", err)
	}
	destDir := t.TempDir()
	if err := extractBackupArchive(archive, destDir); err != nil {
		t.Fatalf("extractBackupArchive: %v", err)
	}
	got, err := os.ReadFile(stagedBackupPath(t, destDir, "config/ssl/key.pem"))
	if err != nil {
		t.Fatalf("ssl/ was not included despite includeSSL=true: %v", err)
	}
	if string(got) != "private key material" {
		t.Fatalf("ssl key content mismatch: %q", got)
	}
	if _, err := os.Stat(filepath.Join(destDir, "data")); err == nil {
		t.Fatal("data/ was included in the archive despite includeData=false")
	}
}

func TestBuildBackupArchive_IncludesOnlyReferencedConnectionTLSFilesByDefault(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	sslDir := filepath.Join(configDir, "ssl")
	dbDir := filepath.Join(root, "db")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	server := `db:
  tls:
    ca: db-ca.pem
    cert: db-client.pem
    key: db-client-key.pem
`
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(server), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := `db:
  cache:
    tls:
      ca: cache-ca.pem
      cert: cache-client.pem
      key: cache-client-key.pem
`
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "cache.yml"), []byte(cache), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := `logging:
  syslog:
    tls:
      ca: syslog-ca.pem
      cert: syslog-client.pem
      key: syslog-client-key.pem
`
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "logs.yml"), []byte(logs), 0o600); err != nil {
		t.Fatal(err)
	}
	referenced := []string{"cache-ca.pem", "cache-client.pem", "cache-client-key.pem", "syslog-ca.pem", "syslog-client.pem", "syslog-client-key.pem"}
	for _, name := range append(append([]string{}, referenced...), "db-ca.pem", "db-client.pem", "db-client-key.pem", "unreferenced.pem") {
		if err := os.WriteFile(filepath.Join(sslDir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	layout := backupArchiveLayout{configDir: configDir, dbDir: dbDir}
	archive, err := buildBackupArchive(map[string]interface{}{}, layout)
	if err != nil {
		t.Fatalf("buildBackupArchive: %v", err)
	}
	destDir := t.TempDir()
	if err := extractBackupArchive(archive, destDir); err != nil {
		t.Fatalf("extractBackupArchive: %v", err)
	}
	for _, name := range referenced {
		info, err := os.Stat(stagedBackupPath(t, destDir, "config/ssl/"+name))
		if err != nil {
			t.Errorf("referenced TLS file %q was not backed up: %v", name, err)
		} else if strings.HasPrefix(name, "syslog-client-key") && info.Mode().Perm() != 0o600 {
			t.Errorf("syslog client key mode = %o, want 600", info.Mode().Perm())
		}
	}
	if _, err := os.Stat(stagedBackupPath(t, destDir, "config/ssl/unreferenced.pem")); err == nil {
		t.Fatal("unreferenced SSL file was included without --include-ssl")
	}
	manifestBytes, err := os.ReadFile(stagedBackupPath(t, destDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]interface{}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	contents, _ := manifest["contents"].([]interface{})
	found := false
	for _, item := range contents {
		if item == "connection TLS files" {
			found = true
		}
		if item == "ssl/" {
			t.Fatal("full SSL directory was reported as included")
		}
	}
	if !found {
		t.Errorf("manifest contents omitted the included connection TLS files: %#v", contents)
	}
}

func TestBuildBackupArchive_MissingDirsSkipped(t *testing.T) {
	tmp := t.TempDir()
	layout := backupArchiveLayout{
		configDir:   filepath.Join(tmp, "no-config"),
		dataDir:     filepath.Join(tmp, "no-data"),
		dbDir:       filepath.Join(tmp, "no-db"),
		includeData: true,
	}
	manifest := map[string]interface{}{"encrypted": false}
	archive, err := buildBackupArchive(manifest, layout)
	if err != nil {
		t.Fatalf("buildBackupArchive with missing dirs: %v", err)
	}
	destDir := t.TempDir()
	if err := extractBackupArchive(archive, destDir); err != nil {
		t.Fatalf("extractBackupArchive: %v", err)
	}
	if _, err := os.Stat(stagedBackupPath(t, destDir, "manifest.json")); err != nil {
		t.Fatalf("manifest missing from extracted archive: %v", err)
	}
}

func TestRemoteBackupExcludesLocalMirrorAndRecordsSourceDriver(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dbDir := filepath.Join(root, "db")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"server.db": "stale local database", "cache.db": "remote replica"} {
		if err := os.WriteFile(filepath.Join(dbDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	layout := backupArchiveLayout{
		configDir:    configDir,
		dbDir:        dbDir,
		cacheDBPath:  filepath.Join(dbDir, "cache.db"),
		sourceDriver: "libsql",
	}
	files, err := collectBackupFiles(layout)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("remote backup files = %#v, want no local database files", files)
	}
	if contents := backupArchiveContents(layout); containsBackupContent(contents, "server.db") {
		t.Fatalf("remote backup contents include server.db: %#v", contents)
	}
	archive, err := buildBackupArchiveFromFiles(map[string]interface{}{"source_driver": "mariadb"}, layout, []backupFileRecord{
		backupRecord("app_secrets.json", []byte("[]")),
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := readBackupManifest(archive)
	if err != nil {
		t.Fatal(err)
	}
	if got := manifest["source_driver"]; got != "libsql" {
		t.Fatalf("source_driver = %#v, want libsql", got)
	}
}

func TestRemoteBackupExcludesCacheSidecarsFromIncludedData(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(dataDir, "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(cacheDir, "cache.db")
	for name, contents := range map[string]string{
		"cache.db":         "mirror",
		"cache.db-wal":     "wal",
		"cache.db-shm":     "shm",
		"cache.db-journal": "journal",
		"keep.txt":         "user data",
	} {
		path := filepath.Join(cacheDir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	layout := backupArchiveLayout{
		dataDir:      dataDir,
		dbDir:        filepath.Join(root, "db"),
		cacheDBPath:  cachePath,
		sourceDriver: "libsql",
		includeData:  true,
	}
	files, err := collectBackupFiles(layout)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "data/cache/keep.txt" {
		t.Fatalf("remote backup data files = %#v, want only data/cache/keep.txt", files)
	}
}

func TestVerifyBackupDatabaseIntegrityHonorsArchivedContents(t *testing.T) {
	root := t.TempDir()
	if err := verifyBackupDatabaseIntegrity(root, map[string]interface{}{
		"contents": []interface{}{"app_secrets.json"},
	}); err != nil {
		t.Fatalf("remote archive without local database failed integrity check: %v", err)
	}
	if err := verifyBackupDatabaseIntegrity(root, map[string]interface{}{
		"contents": []interface{}{"app_secrets.json", "server.db"},
	}); err == nil {
		t.Fatal("SQLite archive missing its declared server.db passed integrity check")
	}
}

func containsBackupContent(contents []string, target string) bool {
	for _, content := range contents {
		if content == target {
			return true
		}
	}
	return false
}

func TestExtractBackupArchive_EncryptedRoundTrip(t *testing.T) {
	srcDir := t.TempDir()
	configDir := filepath.Join(srcDir, "config")
	dataDir := filepath.Join(srcDir, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 9090\n"), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	layout := backupArchiveLayout{configDir: configDir, dataDir: dataDir, dbDir: filepath.Join(srcDir, "db")}
	manifest := map[string]interface{}{"encrypted": true, "encryption_method": "AES-256-GCM"}
	archive, err := buildBackupArchive(manifest, layout)
	if err != nil {
		t.Fatalf("buildBackupArchive: %v", err)
	}
	enc, err := encryptBackupArchive(archive, "restore-password")
	if err != nil {
		t.Fatalf("encryptBackupArchive: %v", err)
	}
	dec, err := decryptBackupArchive(enc, "restore-password")
	if err != nil {
		t.Fatalf("decryptBackupArchive: %v", err)
	}
	destDir := t.TempDir()
	if err := extractBackupArchive(dec, destDir); err != nil {
		t.Fatalf("extractBackupArchive: %v", err)
	}
	got, err := os.ReadFile(stagedBackupPath(t, destDir, "config/server.yml"))
	if err != nil {
		t.Fatalf("read extracted server.yml: %v", err)
	}
	if string(got) != "port: 9090\n" {
		t.Fatalf("server.yml mismatch: %q", got)
	}
}

func TestExtractBackupArchive_RejectsCorruptGzip(t *testing.T) {
	if err := extractBackupArchive([]byte("not a gzip archive"), t.TempDir()); err == nil {
		t.Fatal("expected error extracting non-gzip data")
	}
}

func TestExtractBackupArchive_RejectsPathTraversal(t *testing.T) {
	cases := []string{
		"../../etc/passwd",
		"../escape.txt",
		"/etc/passwd",
		"config/../../../etc/passwd",
	}
	for _, name := range cases {
		archive := maliciousTarGz(t, name)
		destDir := t.TempDir()
		if err := extractBackupArchive(archive, destDir); err == nil {
			t.Fatalf("expected path-traversal rejection for entry %q", name)
		}
		if _, statErr := os.Stat(filepath.Join(destDir, "..", "escape.txt")); statErr == nil {
			t.Fatalf("entry %q escaped destination directory", name)
		}
	}
}

func TestExtractBackupArchiveWithLimits(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dbDir := filepath.Join(root, "db")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), bytes.Repeat([]byte("x"), 64<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "server.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive, err := buildBackupArchive(map[string]interface{}{}, backupArchiveLayout{configDir: configDir, dbDir: dbDir})
	if err != nil {
		t.Fatalf("buildBackupArchive: %v", err)
	}
	base := defaultBackupRestoreLimits()
	tests := []struct {
		name   string
		limits BackupRestoreLimits
	}{
		{"archive size", BackupRestoreLimits{MaxArchiveSize: 1, MaxExpandedSize: base.MaxExpandedSize, MaxFiles: base.MaxFiles, MaxFileSize: base.MaxFileSize, MaxRatio: base.MaxRatio}},
		{"expanded size", BackupRestoreLimits{MaxArchiveSize: base.MaxArchiveSize, MaxExpandedSize: 10, MaxFiles: base.MaxFiles, MaxFileSize: base.MaxFileSize, MaxRatio: base.MaxRatio}},
		{"file count", BackupRestoreLimits{MaxArchiveSize: base.MaxArchiveSize, MaxExpandedSize: base.MaxExpandedSize, MaxFiles: 1, MaxFileSize: base.MaxFileSize, MaxRatio: base.MaxRatio}},
		{"file size", BackupRestoreLimits{MaxArchiveSize: base.MaxArchiveSize, MaxExpandedSize: base.MaxExpandedSize, MaxFiles: base.MaxFiles, MaxFileSize: 4, MaxRatio: base.MaxRatio}},
		{"compression ratio", BackupRestoreLimits{MaxArchiveSize: base.MaxArchiveSize, MaxExpandedSize: base.MaxExpandedSize, MaxFiles: base.MaxFiles, MaxFileSize: base.MaxFileSize, MaxRatio: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := extractBackupArchiveWithLimits(archive, t.TempDir(), tt.limits); err == nil {
				t.Fatal("expected configured archive limit to reject input")
			}
		})
	}
}

func TestBackupHeaderBKUP1AndIncrementalBase(t *testing.T) {
	encoded, err := encryptBackupArchive([]byte("payload"), "password", "ipgaze_backup_2026-01-01.tar.gz.enc")
	if err != nil {
		t.Fatal(err)
	}
	header, err := readBackupEncryptionHeader(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if header.baseName != "ipgaze_backup_2026-01-01.tar.gz.enc" || header.memory != 65536 || header.iterations != 3 || header.threads != 4 {
		t.Fatalf("unexpected BKUP1 header: %#v", header)
	}
	if got := len(header.raw); got != backupHeaderFixedLen+len(header.baseName) {
		t.Fatalf("header length = %d", got)
	}
	if _, err := decryptBackupArchive(encoded, "password"); err != nil {
		t.Fatal(err)
	}
	encoded[backupHeaderFixedLen] ^= 1
	if _, err := decryptBackupArchive(encoded, "password"); err == nil {
		t.Fatal("modified header authenticated")
	}
}

func TestCollectBackupFilesRedactsHostSecrets(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	original := []byte("server:\n  operator_token: operator-token-value\n  database:\n    token: database-token-value\nbackup:\n  encryption:\n    password: 'enc:v1:backup-password-value'\n")
	if err := os.WriteFile(secretsPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := collectBackupFiles(backupArchiveLayout{configDir: configDir})
	if err != nil {
		t.Fatalf("collectBackupFiles: %v", err)
	}
	if len(files) != 1 || files[0].Path != "config/secrets.yml" {
		t.Fatalf("backup files = %#v, want only config/secrets.yml", files)
	}
	var copied map[string]any
	if err := yaml.Unmarshal(files[0].data, &copied); err != nil {
		t.Fatalf("parse archived secrets.yml: %v", err)
	}
	server := copied["server"].(map[string]any)
	if got := server["operator_token"]; got != "" {
		t.Errorf("archived server.operator_token = %#v, want blank", got)
	}
	backup := copied["backup"].(map[string]any)
	encryption := backup["encryption"].(map[string]any)
	if got := encryption["password"]; got != "" {
		t.Errorf("archived backup.encryption.password = %#v, want blank", got)
	}
	database := server["database"].(map[string]any)
	if got := database["token"]; got != "database-token-value" {
		t.Errorf("archived unrelated database token = %#v, want unchanged", got)
	}
	if bytes.Contains(files[0].data, []byte("operator-token-value")) || bytes.Contains(files[0].data, []byte("backup-password-value")) {
		t.Fatal("archived secrets.yml contains a redacted credential")
	}
	after, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read source secrets.yml: %v", err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("collectBackupFiles modified the source secrets.yml")
	}
}

func TestCollectBackupFiles_IncludesExternalTLSReferences(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(root, "manual-cert.pem")
	keyPath := filepath.Join(root, "manual-key.pem")
	if err := os.WriteFile(certPath, []byte("certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	serverYAML := "ssl:\n  cert: " + certPath + "\n  key: " + keyPath + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := collectBackupFiles(backupArchiveLayout{configDir: configDir})
	if err != nil {
		t.Fatalf("collectBackupFiles: %v", err)
	}
	found := map[string]string{}
	for _, file := range files {
		found[file.Path] = string(file.data)
	}
	if found["config/ssl-external/cert.pem"] != "certificate" || found["config/ssl-external/key.pem"] != "private key" {
		t.Fatalf("external TLS archive contents = %#v", found)
	}
	contents := backupArchiveContents(backupArchiveLayout{configDir: configDir})
	foundContents := false
	for _, item := range contents {
		if item == "ssl-external/" {
			foundContents = true
		}
	}
	if !foundContents {
		t.Fatalf("manifest contents omit ssl-external/: %v", contents)
	}
}

func TestRestoreExternalTLSFilesRewritesConfigAndProtectsKey(t *testing.T) {
	configDir := t.TempDir()
	finalConfigDir := filepath.Join(t.TempDir(), "config")
	externalDir := filepath.Join(configDir, "ssl-external")
	if err := os.MkdirAll(externalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := stagedBackupPath(t, configDir, "ssl-external/cert.pem")
	keyPath := stagedBackupPath(t, configDir, "ssl-external/key.pem")
	serverPath := stagedBackupPath(t, configDir, "server.yml")
	if err := os.WriteFile(certPath, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverPath, []byte("ssl:\n  cert: /old/cert.pem\n  key: /old/key.pem\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreExternalTLSFiles(configDir, finalConfigDir); err != nil {
		t.Fatalf("restoreExternalTLSFiles: %v", err)
	}
	keyInfo, err := os.Stat(stagedBackupPath(t, configDir, "ssl/external-key.pem"))
	if err != nil {
		t.Fatalf("stat restored key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Errorf("restored key mode = %04o, want 0600", keyInfo.Mode().Perm())
	}
	serverYAML, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverYAML), filepath.Join(finalConfigDir, "ssl", "external-cert.pem")) || !strings.Contains(string(serverYAML), filepath.Join(finalConfigDir, "ssl", "external-key.pem")) {
		t.Errorf("restored config does not point inside config/ssl: %s", serverYAML)
	}
}

func TestBackupSelectedReadErrorIncludesOwnershipContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selected.yml")
	if err := os.WriteFile(path, []byte("selected"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got := backupSelectedReadError(path, info, os.ErrPermission).Error()
	for _, want := range []string{"open " + path, "permission denied", "owner ", "mode 0600", "running as "} {
		if !strings.Contains(got, want) {
			t.Errorf("diagnostic %q does not contain %q", got, want)
		}
	}
}

func TestCollectBackupFilesIgnoresUnlistedUnreadableConfigEntry(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(configDir, ".service-account-created")
	listener, err := net.Listen("unix", markerPath)
	if err != nil {
		t.Skipf("Unix-domain socket fixture unavailable: %v", err)
	}
	defer func() { _ = listener.Close() }()

	files, err := collectBackupFiles(backupArchiveLayout{configDir: configDir})
	if err != nil {
		t.Fatalf("collectBackupFiles failed on an unlisted config entry: %v", err)
	}
	if len(files) != 1 || files[0].Path != filepath.ToSlash(filepath.Join(filepath.Base(configDir), "server.yml")) {
		t.Fatalf("backup files = %#v, want only server.yml", files)
	}
}

func TestCollectBackupFilesFailsForSelectedConfigEntry(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(configDir, "server.yml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := collectBackupFiles(backupArchiveLayout{configDir: configDir}); err == nil {
		t.Fatal("collectBackupFiles accepted server.yml as a directory")
	}
}

func TestBackupManifestUsesUnixMtime(t *testing.T) {
	archive, err := buildBackupArchiveFromFiles(map[string]interface{}{}, backupArchiveLayout{}, []backupFileRecord{
		backupRecord("server.yml", []byte("port: 8080\n")),
	})
	if err != nil {
		t.Fatalf("buildBackupArchiveFromFiles: %v", err)
	}
	manifest, err := readBackupManifest(archive)
	if err != nil {
		t.Fatalf("readBackupManifest: %v", err)
	}
	entries, ok := manifest["files"].([]interface{})
	if !ok || len(entries) != 1 {
		t.Fatalf("manifest files = %#v, want one entry", manifest["files"])
	}
	entry, ok := entries[0].(map[string]interface{})
	if !ok {
		t.Fatalf("manifest file entry = %#v, want object", entries[0])
	}
	if _, ok := entry["mtime"].(float64); !ok {
		t.Fatalf("manifest mtime = %#v (%T), want numeric Unix seconds", entry["mtime"], entry["mtime"])
	}
}

func TestParseBackupFileManifestRejectsTimestampMigration(t *testing.T) {
	_, err := parseBackupFileManifest([]interface{}{map[string]interface{}{
		"path":   "server.yml",
		"size":   float64(1),
		"mtime":  "2026-12-31T12:00:00Z",
		"sha256": strings.Repeat("0", 64),
	}})
	if err == nil || !strings.Contains(err.Error(), "invalid mtime") {
		t.Fatalf("parseBackupFileManifest() error = %v, want invalid numeric mtime", err)
	}
}

func TestBackupLimitsCountDirectoryEntries(t *testing.T) {
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, name := range []string{"config/", "config/template/"} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o700}); err != nil {
			t.Fatalf("write directory header: %v", err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}

	limits := defaultBackupRestoreLimits()
	limits.MaxFiles = 1
	archive := buffer.Bytes()
	if err := validateCombinedBackupLimits([][]byte{archive}, limits); err == nil {
		t.Fatal("validateCombinedBackupLimits accepted two directory entries with a one-entry limit")
	}
	if err := extractBackupArchiveWithLimits(archive, t.TempDir(), limits); err == nil {
		t.Fatal("extractBackupArchiveWithLimits accepted two directory entries with a one-entry limit")
	}
}

func TestExtractBackupArchivesEnforcesCombinedLimitsBeforeWriting(t *testing.T) {
	makeArchive := func(name string) []byte {
		var buffer bytes.Buffer
		gzipWriter := gzip.NewWriter(&buffer)
		tarWriter := tar.NewWriter(gzipWriter)
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o700}); err != nil {
			t.Fatalf("write directory header: %v", err)
		}
		if err := tarWriter.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gzipWriter.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}

	destDir := t.TempDir()
	limits := defaultBackupRestoreLimits()
	limits.MaxFiles = 1
	err := extractBackupArchivesWithLimits([][]byte{makeArchive("base/"), makeArchive("incremental/")}, destDir, limits)
	if err == nil {
		t.Fatal("extractBackupArchivesWithLimits accepted a combined entry count over the limit")
	}
	entries, readErr := os.ReadDir(destDir)
	if readErr != nil {
		t.Fatalf("read destination after rejected restore: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("rejected combined restore wrote %d destination entries", len(entries))
	}
}

func TestRedactBackupSecretsPreservesNVDFeedURL(t *testing.T) {
	original := []byte("data:\n  nvd:\n    url: https://nvd.nist.gov/feeds/json/cve/2.0\n")
	redacted, err := redactBackupSecrets(original)
	if err != nil {
		t.Fatalf("redactBackupSecrets: %v", err)
	}
	if !bytes.Equal(redacted, original) {
		t.Fatalf("NVD feed URL changed: got %q, want %q", redacted, original)
	}
}

func TestRestoreBackupOperatorTokenPreservesOtherSecrets(t *testing.T) {
	configDir := t.TempDir()
	path := stagedBackupPath(t, configDir, "secrets.yml")
	original := []byte("server:\n  operator_token: \"\"\n  database:\n    token: db-token\nbackup:\n  encryption:\n    password: \"\"\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreBackupOperatorToken(configDir, "target-operator-token"); err != nil {
		t.Fatalf("restoreBackupOperatorToken: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read restored secrets.yml: %v", err)
	}
	var restored map[string]any
	if err := yaml.Unmarshal(data, &restored); err != nil {
		t.Fatalf("parse restored secrets.yml: %v", err)
	}
	server := restored["server"].(map[string]any)
	if got := server["operator_token"]; got != "target-operator-token" {
		t.Errorf("restored server.operator_token = %#v, want target token", got)
	}
	backup := restored["backup"].(map[string]any)
	encryption := backup["encryption"].(map[string]any)
	if got := encryption["password"]; got != "" {
		t.Errorf("restored backup password = %#v, want blank", got)
	}
	database := server["database"].(map[string]any)
	if got := database["token"]; got != "db-token" {
		t.Errorf("restored unrelated database token = %#v, want unchanged", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat restored secrets.yml: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("restored secrets.yml permissions = %#o, want 0600", info.Mode().Perm())
	}
}

func TestBackupKeyMaterialMismatches(t *testing.T) {
	archiveSecret := bytes.Repeat([]byte{1}, 32)
	liveSecret := bytes.Repeat([]byte{1}, 32)
	tests := []struct {
		name           string
		archiveSecret  []byte
		liveSecret     []byte
		archivePGP     string
		livePGP        string
		wantMismatches []string
	}{
		{name: "matching key material", archiveSecret: archiveSecret, liveSecret: liveSecret, archivePGP: "abcd", livePGP: "ABCD"},
		{name: "installation secret mismatch", archiveSecret: archiveSecret, liveSecret: bytes.Repeat([]byte{2}, 32), archivePGP: "abcd", livePGP: "abcd", wantMismatches: []string{"installation_secret"}},
		{name: "PGP fingerprint mismatch", archiveSecret: archiveSecret, liveSecret: liveSecret, archivePGP: "abcd", livePGP: "ef01", wantMismatches: []string{"pgp_fingerprint"}},
		{name: "both differ", archiveSecret: archiveSecret, liveSecret: bytes.Repeat([]byte{2}, 32), archivePGP: "abcd", livePGP: "ef01", wantMismatches: []string{"installation_secret", "pgp_fingerprint"}},
		{name: "missing live secret", archiveSecret: archiveSecret, archivePGP: "abcd", livePGP: "abcd", wantMismatches: []string{"installation_secret"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := backupKeyMaterialMismatches(test.archiveSecret, test.liveSecret, test.archivePGP, test.livePGP)
			if !reflect.DeepEqual(got, test.wantMismatches) {
				t.Fatalf("backupKeyMaterialMismatches() = %v, want %v", got, test.wantMismatches)
			}
		})
	}
}

func TestRemoteBackupRequiresKnownSourceDriver(t *testing.T) {
	layout := backupArchiveLayout{cacheDBPath: filepath.Join(t.TempDir(), "cache.db")}
	if _, err := buildBackupArchiveFromFiles(map[string]interface{}{}, layout, nil); err == nil {
		t.Fatal("remote backup without a source driver was accepted")
	}
}

func TestRemoteBackupKeyMaterialMismatchesChecksFreshRemoteSecret(t *testing.T) {
	archiveSecret := bytes.Repeat([]byte{1}, 32)
	archiveConfig := t.TempDir()
	archiveSecretsPath := filepath.Join(t.TempDir(), "app_secrets.json")
	archiveSecrets, err := json.Marshal([]backupSecretRecord{{
		Name:      string(security.SecretInstallationSecret),
		Value:     base64.StdEncoding.EncodeToString(archiveSecret),
		UpdatedAt: "2026-01-01T00:00:00Z",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archiveSecretsPath, archiveSecrets, 0o600); err != nil {
		t.Fatal(err)
	}

	liveDB := openTestDB(t)
	if err := importBackupAppSecrets(liveDB, []backupSecretRecord{{
		Name:      string(security.SecretInstallationSecret),
		Value:     base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		UpdatedAt: "2026-01-01T00:00:00Z",
	}}); err != nil {
		t.Fatal(err)
	}
	mismatches, present, err := remoteBackupKeyMaterialMismatches(liveDB, archiveConfig, archiveSecretsPath)
	if err != nil {
		t.Fatalf("remoteBackupKeyMaterialMismatches: %v", err)
	}
	if !present || !reflect.DeepEqual(mismatches, []string{"installation_secret"}) {
		t.Fatalf("remote key comparison = %v, %t; want installation_secret mismatch, true", mismatches, present)
	}

	emptyDB := openTestDB(t)
	mismatches, present, err = remoteBackupKeyMaterialMismatches(emptyDB, archiveConfig, archiveSecretsPath)
	if err != nil {
		t.Fatalf("remoteBackupKeyMaterialMismatches without live key material: %v", err)
	}
	if present || len(mismatches) != 0 {
		t.Fatalf("empty remote key comparison = %v, %t; want no mismatch and no live key material", mismatches, present)
	}

	archiveKey, err := pgp.Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatalf("generate archived PGP key: %v", err)
	}
	archiveSecurityDir := filepath.Join(archiveConfig, "security")
	if err := os.MkdirAll(archiveSecurityDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveSecurityDir, "pgp.pub.asc"), []byte(archiveKey.PublicArmor), 0o600); err != nil {
		t.Fatal(err)
	}
	pgpDB := openTestDB(t)
	if err := importBackupAppSecrets(pgpDB, []backupSecretRecord{{
		Name:      string(security.SecretInstallationSecret),
		Value:     base64.StdEncoding.EncodeToString(archiveSecret),
		UpdatedAt: "2026-01-01T00:00:00Z",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := pgp.InsertRecord(pgpDB, "live-pgp-fingerprint", time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mismatches, present, err = remoteBackupKeyMaterialMismatches(pgpDB, archiveConfig, archiveSecretsPath)
	if err != nil {
		t.Fatalf("remoteBackupKeyMaterialMismatches with a live PGP key: %v", err)
	}
	if !present || !reflect.DeepEqual(mismatches, []string{"pgp_fingerprint"}) {
		t.Fatalf("remote PGP comparison = %v, %t; want PGP fingerprint mismatch, true", mismatches, present)
	}
}

func TestPreserveRemoteBackupKeyMaterial(t *testing.T) {
	root := t.TempDir()
	liveConfig := filepath.Join(root, "live")
	extractedConfig := filepath.Join(root, "extracted")
	for _, dir := range []string{
		filepath.Join(liveConfig, "security", "archive"),
		filepath.Join(extractedConfig, "security", "archive"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(liveConfig, "secrets.yml"):                         "server:\n  operator_token: live-token\n",
		stagedBackupPath(t, extractedConfig, "secrets.yml"):              "server:\n  operator_token: archived-token\n",
		filepath.Join(liveConfig, "security", "pgp.pub.asc"):             "live-public-key",
		stagedBackupPath(t, extractedConfig, "security/pgp.pub.asc"):     "archived-public-key",
		filepath.Join(liveConfig, "security", "archive", "live.key"):     "live-retired-key",
		stagedBackupPath(t, extractedConfig, "security/archive/old.key"): "archive-only-key",
	}
	for path, contents := range files {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := preserveRemoteBackupKeyMaterial(liveConfig, extractedConfig); err != nil {
		t.Fatalf("preserveRemoteBackupKeyMaterial: %v", err)
	}
	for path, want := range map[string]string{
		stagedBackupPath(t, extractedConfig, "secrets.yml"):               "server:\n  operator_token: live-token\n",
		stagedBackupPath(t, extractedConfig, "security/pgp.pub.asc"):      "live-public-key",
		stagedBackupPath(t, extractedConfig, "security/archive/live.key"): "live-retired-key",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read preserved file %s: %v", path, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if _, err := os.Stat(stagedBackupPath(t, extractedConfig, "security/archive/old.key")); !os.IsNotExist(err) {
		t.Errorf("archive-only retired key remained after preservation: err=%v", err)
	}
}

func TestBackupHeaderRejectsKDFBoundsBeforeDerivation(t *testing.T) {
	encoded, err := encryptBackupArchive([]byte("payload"), "password")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		offset int
		value  uint32
	}{
		{name: "memory above maximum", offset: 21, value: backupMaxArgonMemory + 1},
		{name: "memory below minimum", offset: 21, value: backupMinArgonMemory - 1},
		{name: "iterations above maximum", offset: 25, value: backupMaxArgonTime + 1},
		{name: "threads above maximum", offset: 29, value: backupMaxArgonThreads + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutated := append([]byte(nil), encoded...)
			binary.BigEndian.PutUint32(mutated[test.offset:test.offset+4], test.value)
			if _, err := decryptBackupArchive(mutated, "password"); err == nil {
				t.Fatalf("out-of-range Argon2 parameter accepted: %d", test.value)
			}
		})
	}
}
