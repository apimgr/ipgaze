package run

import (
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/security"
)

func TestReadStartupDNSImportContinuesAfterInvalidFile(t *testing.T) {
	dir := t.TempDir()
	if got := readStartupDNSImport(dir, "missing.conf"); got != nil {
		t.Fatalf("invalid file import = %#v, want no imported values", got)
	}
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "valid.conf"), []byte(`key "acme" { algorithm hmac-sha256.; secret "secret"; };`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readStartupDNSImport(dir, "valid.conf")
	if got["DNSUPDATE_TSIG_KEY"] != "acme" || got["DNSUPDATE_TSIG_SECRET"] != "secret" {
		t.Fatalf("valid import = %#v", got)
	}
}

func TestSyncDNSCredentialStateClearsValidationAfterCredentialChange(t *testing.T) {
	store := openTestDB(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	cfg := config.DefaultConfig()
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	cfg.Server.SSL.LetsEncrypt.DNS.Provider = "cloudflare"
	cfg.Server.SSL.LetsEncrypt.DNS.Credentials.Values = map[string]string{
		"CF_DNS_API_TOKEN": sealTestDNSCredential(t, key, "old-token"),
	}
	if err := syncDNSCredentialState(store, cfg); err != nil {
		t.Fatalf("initial syncDNSCredentialState: %v", err)
	}
	if _, err := store.Exec(`INSERT INTO app_secrets (name,value,updated_at) VALUES ('dns_validated_at',?,?)`, time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("insert validation timestamp: %v", err)
	}
	cfg.Server.SSL.LetsEncrypt.DNS.Credentials.Values["CF_DNS_API_TOKEN"] = sealTestDNSCredential(t, key, "new-token")
	if err := syncReloadedDNSCredentialState(store, cfg); err != nil {
		t.Fatalf("changed syncReloadedDNSCredentialState: %v", err)
	}
	var timestamp string
	err := store.QueryRow(`SELECT value FROM app_secrets WHERE name = 'dns_validated_at'`).Scan(&timestamp)
	if err != sql.ErrNoRows {
		t.Fatalf("dns_validated_at query error = %v, want sql.ErrNoRows (value %q)", err, timestamp)
	}
}

func sealTestDNSCredential(t *testing.T, key []byte, value string) string {
	t.Helper()
	ciphertext, err := security.EncryptWithSecret(key, []byte(value), "dns_credentials:CF_DNS_API_TOKEN")
	if err != nil {
		t.Fatalf("encrypt test DNS credential: %v", err)
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
}
