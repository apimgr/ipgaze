package security

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/db"
)

// openMemDB opens an in-memory SQLite database with the full schema applied.
func openMemDB(t *testing.T) *db.Store {
	t.Helper()
	conn, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open SQLite store: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := db.EnsureSchema(conn); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	return conn
}

// ---------------------------------------------------------------------------
// EncryptWithSecret / DecryptWithSecret
// ---------------------------------------------------------------------------

func TestEncryptDecryptWithSecret_RoundTrip(t *testing.T) {
	secret := []byte("a-32-byte-or-longer-secret-value")
	plaintext := []byte("the quick brown fox jumps over the lazy dog")

	ciphertext, err := EncryptWithSecret(secret, plaintext, "test:info")
	if err != nil {
		t.Fatalf("EncryptWithSecret() error: %v", err)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Error("EncryptWithSecret() returned plaintext unchanged")
	}

	got, err := DecryptWithSecret(secret, ciphertext, "test:info")
	if err != nil {
		t.Fatalf("DecryptWithSecret() error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("DecryptWithSecret() = %q, want %q", got, plaintext)
	}
}

func TestEncryptWithSecret_NondeterministicNonce(t *testing.T) {
	secret := []byte("a-32-byte-or-longer-secret-value")
	plaintext := []byte("same plaintext")

	c1, err := EncryptWithSecret(secret, plaintext, "test:info")
	if err != nil {
		t.Fatalf("EncryptWithSecret() error: %v", err)
	}
	c2, err := EncryptWithSecret(secret, plaintext, "test:info")
	if err != nil {
		t.Fatalf("EncryptWithSecret() error: %v", err)
	}
	if bytes.Equal(c1, c2) {
		t.Error("EncryptWithSecret() produced identical ciphertext across calls (nonce should differ)")
	}
}

func TestDecryptWithSecret_WrongSecretFails(t *testing.T) {
	secret := []byte("a-32-byte-or-longer-secret-value")
	wrongSecret := []byte("a-different-32-byte-secret-value")
	plaintext := []byte("secret payload")

	ciphertext, err := EncryptWithSecret(secret, plaintext, "test:info")
	if err != nil {
		t.Fatalf("EncryptWithSecret() error: %v", err)
	}

	if _, err := DecryptWithSecret(wrongSecret, ciphertext, "test:info"); err == nil {
		t.Error("DecryptWithSecret() succeeded with wrong secret, want error")
	}
}

func TestDecryptWithSecret_WrongInfoFails(t *testing.T) {
	secret := []byte("a-32-byte-or-longer-secret-value")
	plaintext := []byte("secret payload")

	ciphertext, err := EncryptWithSecret(secret, plaintext, "test:info-a")
	if err != nil {
		t.Fatalf("EncryptWithSecret() error: %v", err)
	}

	if _, err := DecryptWithSecret(secret, ciphertext, "test:info-b"); err == nil {
		t.Error("DecryptWithSecret() succeeded with mismatched info, want error")
	}
}

func TestDecryptWithSecret_TamperedCiphertextFails(t *testing.T) {
	secret := []byte("a-32-byte-or-longer-secret-value")
	plaintext := []byte("secret payload")

	ciphertext, err := EncryptWithSecret(secret, plaintext, "test:info")
	if err != nil {
		t.Fatalf("EncryptWithSecret() error: %v", err)
	}
	tampered := make([]byte, len(ciphertext))
	copy(tampered, ciphertext)
	tampered[len(tampered)-1] ^= 0xFF

	if _, err := DecryptWithSecret(secret, tampered, "test:info"); err == nil {
		t.Error("DecryptWithSecret() succeeded with tampered ciphertext, want error")
	}
}

func TestDecryptWithSecret_TooShortCiphertext(t *testing.T) {
	secret := []byte("a-32-byte-or-longer-secret-value")

	if _, err := DecryptWithSecret(secret, []byte("short"), "test:info"); err == nil {
		t.Error("DecryptWithSecret() succeeded with too-short ciphertext, want error")
	}
}

// ---------------------------------------------------------------------------
// GetOrCreateSecret / RotateSecret / PreviousSecret
// ---------------------------------------------------------------------------

func TestGetOrCreateSecret_CreatesAndPersists(t *testing.T) {
	conn := openMemDB(t)

	first, err := GetOrCreateSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("GetOrCreateSecret() error: %v", err)
	}
	if len(first) != 32 {
		t.Errorf("GetOrCreateSecret() len = %d, want 32", len(first))
	}

	second, err := GetOrCreateSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("GetOrCreateSecret() second call error: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Error("GetOrCreateSecret() returned different values on second call")
	}
}

func TestGetOrCreateSecret_DifferentNamesDifferentValues(t *testing.T) {
	conn := openMemDB(t)

	a, err := GetOrCreateSecret(conn, SecretInstallationSecret)
	if err != nil {
		t.Fatalf("GetOrCreateSecret(installation) error: %v", err)
	}
	b, err := GetOrCreateSecret(conn, SecretCSRFTokenSecret)
	if err != nil {
		t.Fatalf("GetOrCreateSecret(csrf) error: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Error("GetOrCreateSecret() returned identical values for different secret names")
	}
}

func TestGetOrCreateSecretRejectsInvalidStoredLength(t *testing.T) {
	conn := openMemDB(t)
	if _, err := conn.Exec(`INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)`, string(SecretInstallationSecret), "AQID", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert malformed secret fixture: %v", err)
	}
	if _, err := GetOrCreateSecret(conn, SecretInstallationSecret); err == nil || !strings.Contains(err.Error(), "must be 32 bytes") {
		t.Fatalf("GetOrCreateSecret() error = %v, want 32-byte validation", err)
	}
}

func TestInstallationSecretRotationPersistsRecoverableMarker(t *testing.T) {
	conn := openMemDB(t)
	if _, err := GetOrCreateSecret(conn, SecretInstallationSecret); err != nil {
		t.Fatalf("initialize installation secret: %v", err)
	}
	if err := RotateSecret(conn, SecretInstallationSecret); err != nil {
		t.Fatalf("rotate installation secret: %v", err)
	}
	pending, err := InstallationSecretRotationPending(conn)
	if err != nil || !pending {
		t.Fatalf("rotation pending = %t, %v; want true", pending, err)
	}
	if _, err := conn.Exec(`UPDATE app_secrets SET value = ? WHERE name = ?`, "2000-01-01T00:00:00Z", string(SecretInstallationSecret)+"_previous_until"); err != nil {
		t.Fatalf("expire validation grace fixture: %v", err)
	}
	previous, err := InstallationSecretRotationPrevious(conn)
	if err != nil || len(previous) != 32 {
		t.Fatalf("recovery previous secret length = %d, err=%v; want 32 bytes after grace", len(previous), err)
	}
	if err := CompleteInstallationSecretRotation(conn); err != nil {
		t.Fatalf("complete installation-secret rotation: %v", err)
	}
	pending, err = InstallationSecretRotationPending(conn)
	if err != nil || pending {
		t.Fatalf("rotation pending after completion = %t, %v; want false", pending, err)
	}
}

func TestPreviousSecret_NoneBeforeRotation(t *testing.T) {
	conn := openMemDB(t)

	if _, err := GetOrCreateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("GetOrCreateSecret() error: %v", err)
	}

	prev, err := PreviousSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("PreviousSecret() error: %v", err)
	}
	if prev != nil {
		t.Errorf("PreviousSecret() = %v, want nil before any rotation", prev)
	}
}

func TestRotateSecret_ChangesCurrentAndKeepsPrevious(t *testing.T) {
	conn := openMemDB(t)

	before, err := GetOrCreateSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("GetOrCreateSecret() error: %v", err)
	}

	if err := RotateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("RotateSecret() error: %v", err)
	}

	after, err := GetOrCreateSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("GetOrCreateSecret() after rotate error: %v", err)
	}
	if bytes.Equal(before, after) {
		t.Error("RotateSecret() did not change the current secret value")
	}

	prev, err := PreviousSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("PreviousSecret() error: %v", err)
	}
	if !bytes.Equal(prev, before) {
		t.Errorf("PreviousSecret() = %v, want previous value %v", prev, before)
	}
}

func TestRotateSecretIfDue(t *testing.T) {
	conn := openMemDB(t)
	before, err := GetOrCreateSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	now := time.Now().UTC()
	rotated, err := RotateSecretIfDue(conn, SecretCookieSigningKey, 90*24*time.Hour, now)
	if err != nil || rotated {
		t.Fatalf("RotateSecretIfDue on fresh secret = %v, %v; want false, nil", rotated, err)
	}
	if _, err := conn.Exec(`UPDATE app_secrets SET updated_at = ? WHERE name = ?`, now.Add(-91*24*time.Hour).UTC().Format(time.RFC3339Nano), string(SecretCookieSigningKey)); err != nil {
		t.Fatalf("make secret overdue: %v", err)
	}
	rotated, err = RotateSecretIfDue(conn, SecretCookieSigningKey, 90*24*time.Hour, now)
	if err != nil || !rotated {
		t.Fatalf("RotateSecretIfDue on overdue secret = %v, %v; want true, nil", rotated, err)
	}
	after, err := GetOrCreateSecret(conn, SecretCookieSigningKey)
	if err != nil {
		t.Fatalf("GetOrCreateSecret after rotation: %v", err)
	}
	if bytes.Equal(before, after) {
		t.Fatal("overdue secret value did not change")
	}
}

func TestRotateSecretIfDueContextTreatsUnparseableTimestampAsDue(t *testing.T) {
	conn := openMemDB(t)
	if _, err := GetOrCreateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	if _, err := conn.Exec(`UPDATE app_secrets SET updated_at = ? WHERE name = ?`, "not-a-timestamp", string(SecretCookieSigningKey)); err != nil {
		t.Fatalf("set invalid timestamp: %v", err)
	}

	rotated, err := RotateSecretIfDueContext(context.Background(), conn, SecretCookieSigningKey, 90*24*time.Hour, time.Now())
	if err != nil || !rotated {
		t.Fatalf("RotateSecretIfDueContext() = %v, %v; want true, nil for an unparseable timestamp", rotated, err)
	}
}

func TestRotateSecretIfDueContextAcceptsSQLiteTimestamp(t *testing.T) {
	conn := openMemDB(t)
	if _, err := GetOrCreateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	now := time.Now().UTC()
	if _, err := conn.Exec(`UPDATE app_secrets SET updated_at = ? WHERE name = ?`, now.Add(-91*24*time.Hour).Format("2006-01-02 15:04:05"), string(SecretCookieSigningKey)); err != nil {
		t.Fatalf("set SQLite timestamp: %v", err)
	}

	rotated, err := RotateSecretIfDueContext(context.Background(), conn, SecretCookieSigningKey, 90*24*time.Hour, now)
	if err != nil || !rotated {
		t.Fatalf("RotateSecretIfDueContext() = %v, %v; want true, nil for a SQLite timestamp", rotated, err)
	}
}

func TestRotateSecretIfDueContextSkipsWhenPreviousValueExists(t *testing.T) {
	conn := openMemDB(t)
	if _, err := GetOrCreateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	if err := RotateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	now := time.Now().UTC()
	if _, err := conn.Exec(`UPDATE app_secrets SET updated_at = ? WHERE name = ?`, now.Add(-91*24*time.Hour).Format(time.RFC3339Nano), string(SecretCookieSigningKey)); err != nil {
		t.Fatalf("make current secret overdue: %v", err)
	}

	rotated, err := RotateSecretIfDueContext(context.Background(), conn, SecretCookieSigningKey, 90*24*time.Hour, now)
	if err != nil || rotated {
		t.Fatalf("RotateSecretIfDueContext() with previous value = %v, %v; want false, nil", rotated, err)
	}
}

func TestRotateSecretIfDueContextHonorsCancellation(t *testing.T) {
	conn := openMemDB(t)
	if _, err := GetOrCreateSecret(conn, SecretCookieSigningKey); err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rotated, err := RotateSecretIfDueContext(ctx, conn, SecretCookieSigningKey, 90*24*time.Hour, time.Now())
	if err == nil || rotated {
		t.Fatalf("RotateSecretIfDueContext() with cancelled context = %v, %v; want false and an error", rotated, err)
	}
}

func TestRotateSecretIfDueContextHandlesCSRF180DayLifetime(t *testing.T) {
	conn := openMemDB(t)
	if _, err := GetOrCreateSecret(conn, SecretCSRFTokenSecret); err != nil {
		t.Fatalf("GetOrCreateSecret: %v", err)
	}
	now := time.Now().UTC()
	if _, err := conn.Exec(`UPDATE app_secrets SET updated_at = ? WHERE name = ?`, now.Add(-181*24*time.Hour).Format(time.RFC3339Nano), string(SecretCSRFTokenSecret)); err != nil {
		t.Fatalf("make CSRF secret overdue: %v", err)
	}
	rotated, err := RotateSecretIfDueContext(context.Background(), conn, SecretCSRFTokenSecret, 180*24*time.Hour, now)
	if err != nil || !rotated {
		t.Fatalf("RotateSecretIfDueContext() for CSRF secret = %v, %v; want true, nil", rotated, err)
	}
}

func TestPreviousSecret_UnknownName(t *testing.T) {
	conn := openMemDB(t)

	prev, err := PreviousSecret(conn, SecretName("does-not-exist"))
	if err != nil {
		t.Fatalf("PreviousSecret() error: %v", err)
	}
	if prev != nil {
		t.Errorf("PreviousSecret() = %v, want nil for unknown secret name", prev)
	}
}
