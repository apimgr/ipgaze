package run

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	cfg.Server.Compliance.Enabled = true
	if _, err := resolveBackupEncryptionPassword(cfg, false); err == nil {
		t.Fatal("expected compliance mode to block unencrypted backups")
	}
}

func TestResolveBackupEncryptionPassword_StandardRequiresEncryption(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Compliance.GDPR = true
	if _, err := resolveBackupEncryptionPassword(cfg, false); err == nil {
		t.Fatal("expected an enabled standard to block unencrypted backups")
	}
}

func TestResolveBackupEncryptionPassword_ComplianceWithPasswordConfigured(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Compliance.Enabled = true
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
	if err := os.WriteFile(filepath.Join(dbDir, "ipgaze.db"), []byte("fake db content"), 0o600); err != nil {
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

	gotManifestBytes, err := os.ReadFile(filepath.Join(destDir, "manifest.json"))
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
	var hasData, hasSecurity, hasDropIns bool
	for _, c := range contents {
		if c == "data/" {
			hasData = true
		}
		if c == "security/" {
			hasSecurity = true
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
	if !hasSecurity {
		t.Fatalf("manifest contents missing security/ directory: %v", contents)
	}
	if !hasDropIns {
		t.Fatalf("manifest contents missing server.d/ directory: %v", contents)
	}
	checksum, _ := gotManifest["checksum"].(string)
	if !strings.HasPrefix(checksum, "sha256:") {
		t.Fatalf("manifest checksum missing or malformed: %q", checksum)
	}
	wantChecksum, err := computeBackupContentChecksum(layout)
	if err != nil {
		t.Fatalf("computeBackupContentChecksum: %v", err)
	}
	if checksum != wantChecksum {
		t.Fatalf("manifest checksum = %q, want %q", checksum, wantChecksum)
	}

	gotServerYML, err := os.ReadFile(filepath.Join(destDir, "config", "server.yml"))
	if err != nil {
		t.Fatalf("read extracted server.yml: %v", err)
	}
	if string(gotServerYML) != "port: 8080\n" {
		t.Fatalf("server.yml mismatch: %q", gotServerYML)
	}
	gotDropIn, err := os.ReadFile(filepath.Join(destDir, "config", "server.d", "10-extra.yml"))
	if err != nil {
		t.Fatalf("read extracted drop-in: %v", err)
	}
	if string(gotDropIn) != "extra: true\n" {
		t.Fatalf("drop-in mismatch: %q", gotDropIn)
	}

	gotNested, err := os.ReadFile(filepath.Join(destDir, "config", "sub", "nested.yml"))
	if err != nil {
		t.Fatalf("read extracted nested.yml: %v", err)
	}
	if string(gotNested) != "nested: true\n" {
		t.Fatalf("nested.yml mismatch: %q", gotNested)
	}

	gotDB, err := os.ReadFile(filepath.Join(destDir, "db", "ipgaze.db"))
	if err != nil {
		t.Fatalf("read extracted db file: %v", err)
	}
	if string(gotDB) != "fake db content" {
		t.Fatalf("db content mismatch: %q", gotDB)
	}

	gotData, err := os.ReadFile(filepath.Join(destDir, "data", "extra.dat"))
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
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverYML := filepath.Join(configDir, "server.yml")
	removedPath := filepath.Join(configDir, "obsolete.txt")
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
	if err := os.WriteFile(filepath.Join(configDir, "new.txt"), []byte("new file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(removedPath); err != nil {
		t.Fatal(err)
	}
	current, err := collectBackupFiles(layout)
	if err != nil {
		t.Fatal(err)
	}
	baseDigest := backupBytesSHA256(baseArchive)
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
	if !ok || len(deleted) != 1 || deleted[0] != "config/obsolete.txt" {
		t.Fatalf("deleted = %#v, want obsolete config file", manifest["deleted"])
	}
	changedFiles, err := readBackupArchiveFiles(incremental)
	if err != nil {
		t.Fatal(err)
	}
	if len(changedFiles) != 2 {
		t.Fatalf("incremental file count = %d, want changed config and new file", len(changedFiles))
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
	got, err := os.ReadFile(filepath.Join(restoreDir, "config", "server.yml"))
	if err != nil || string(got) != "version: two\n" {
		t.Fatalf("restored config = %q, err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "config", "obsolete.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted file remains after restore: err=%v", err)
	}
	got, err = os.ReadFile(filepath.Join(restoreDir, "db", "server.db"))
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

	if _, err := os.Stat(filepath.Join(destDir, "config", "ssl", "key.pem")); err == nil {
		t.Fatal("ssl/ was included in the archive despite includeSSL=false")
	}
	if _, err := os.Stat(filepath.Join(destDir, "data")); err == nil {
		t.Fatal("data/ was included in the archive despite includeData=false")
	}

	gotManifestBytes, err := os.ReadFile(filepath.Join(destDir, "manifest.json"))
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
	got, err := os.ReadFile(filepath.Join(destDir, "config", "ssl", "key.pem"))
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
	server := `server:
  database:
    ssl_ca: db-ca.pem
    ssl_cert: db-client.pem
    ssl_key: db-client-key.pem
`
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(server), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := `cache:
  tls_ca: cache-ca.pem
  tls_cert: cache-client.pem
  tls_key: cache-client-key.pem
`
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "cache.yml"), []byte(cache), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := `server:
  logs:
    remote:
      syslog:
        tls:
          ca_file: syslog-ca.pem
          client_cert_file: syslog-client.pem
          client_key_file: syslog-client-key.pem
`
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "logs.yml"), []byte(logs), 0o600); err != nil {
		t.Fatal(err)
	}
	referenced := []string{"db-ca.pem", "db-client.pem", "db-client-key.pem", "cache-ca.pem", "cache-client.pem", "cache-client-key.pem", "syslog-ca.pem", "syslog-client.pem", "syslog-client-key.pem"}
	for _, name := range append(append([]string{}, referenced...), "unreferenced.pem") {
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
		info, err := os.Stat(filepath.Join(destDir, "config", "ssl", name))
		if err != nil {
			t.Errorf("referenced TLS file %q was not backed up: %v", name, err)
		} else if strings.HasPrefix(name, "syslog-client-key") && info.Mode().Perm() != 0o600 {
			t.Errorf("syslog client key mode = %o, want 600", info.Mode().Perm())
		}
	}
	if _, err := os.Stat(filepath.Join(destDir, "config", "ssl", "unreferenced.pem")); err == nil {
		t.Fatal("unreferenced SSL file was included without --include-ssl")
	}
	manifestBytes, err := os.ReadFile(filepath.Join(destDir, "manifest.json"))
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
	if _, err := os.Stat(filepath.Join(destDir, "manifest.json")); err != nil {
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
	archive, err := buildBackupArchiveFromFiles(map[string]interface{}{}, layout, []backupFileRecord{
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
	got, err := os.ReadFile(filepath.Join(destDir, "config", "server.yml"))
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
	original := []byte("server:\n  token: operator-token-value\n  database:\n    token: database-token-value\nbackup:\n  encryption:\n    password: 'enc:v1:backup-password-value'\n")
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
	if got := server["token"]; got != "" {
		t.Errorf("archived server.token = %#v, want blank", got)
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

func TestRedactBackupSecretsAllowsDataOnlySecrets(t *testing.T) {
	original := []byte("data:\n  cve:\n    api_key: data-only-api-key\n")
	redacted, err := redactBackupSecrets(original)
	if err != nil {
		t.Fatalf("redactBackupSecrets: %v", err)
	}
	if !bytes.Equal(redacted, original) {
		t.Fatalf("data-only secrets changed: got %q, want %q", redacted, original)
	}
}

func TestRestoreBackupOperatorTokenPreservesOtherSecrets(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "secrets.yml")
	original := []byte("server:\n  token: \"\"\n  backup:\n    encryption_password: \"\"\n  database:\n    token: db-token\n")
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
	if got := server["token"]; got != "target-operator-token" {
		t.Errorf("restored server.token = %#v, want target token", got)
	}
	backup := server["backup"].(map[string]any)
	if got := backup["encryption_password"]; got != "" {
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
		filepath.Join(liveConfig, "secrets.yml"):                         "server:\n  token: live-token\n",
		filepath.Join(extractedConfig, "secrets.yml"):                    "server:\n  token: archived-token\n",
		filepath.Join(liveConfig, "security", "pgp.pub.asc"):             "live-public-key",
		filepath.Join(extractedConfig, "security", "pgp.pub.asc"):        "archived-public-key",
		filepath.Join(liveConfig, "security", "archive", "live.key"):     "live-retired-key",
		filepath.Join(extractedConfig, "security", "archive", "old.key"): "archive-only-key",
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
		filepath.Join(extractedConfig, "secrets.yml"):                     "server:\n  token: live-token\n",
		filepath.Join(extractedConfig, "security", "pgp.pub.asc"):         "live-public-key",
		filepath.Join(extractedConfig, "security", "archive", "live.key"): "live-retired-key",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read preserved file %s: %v", path, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(extractedConfig, "security", "archive", "old.key")); !os.IsNotExist(err) {
		t.Errorf("archive-only retired key remained after preservation: err=%v", err)
	}
}

func TestBackupHeaderRejectsKDFBoundsBeforeDerivation(t *testing.T) {
	encoded, err := encryptBackupArchive([]byte("payload"), "password")
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(encoded[21:25], backupMaxArgonMemory+1)
	if _, err := decryptBackupArchive(encoded, "password"); err == nil {
		t.Fatal("out-of-range Argon2 memory accepted")
	}
	binary.BigEndian.PutUint32(encoded[21:25], 8)
	if _, err := decryptBackupArchive(encoded, "password"); err == nil {
		t.Fatal("below-minimum Argon2 memory accepted")
	}
}
