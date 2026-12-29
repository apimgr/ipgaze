package pgp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/security"
)

func TestCommittedRotationRecoversFilesAndStoredReports(t *testing.T) {
	store := openMemDB(t)
	configDir := t.TempDir()
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	oldKey, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypair(configDir, oldKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := InsertRecord(store, oldKey.Fingerprint, oldKey.CreatedAt, oldKey.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	const body = "encrypted report body"
	ciphertext, err := EncryptFor(oldKey.PublicArmor, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(`INSERT INTO security_reports (tracking_id, id_window, severity, component, status, body_enc, body_alg, token_hash) VALUES (?, 1, 'high', 'component', 'received', ?, 'pgp', 'hash')`, "sec_rotation", ciphertext); err != nil {
		t.Fatal(err)
	}

	newKey, err := Rotate("ipgaze", "security@example.com", oldKey.Entity)
	if err != nil {
		t.Fatal(err)
	}
	if err := StageRotation(configDir, newKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Now().UTC().Truncate(time.Second)
	if err := CommitRotation(context.Background(), store, newKey, oldKey.Fingerprint, oldKey.Entity, rotatedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(configDir, SecurityDirName, privateKeyFile)); err != nil {
		t.Fatalf("old active private key disappeared before recovery: %v", err)
	}
	recovered, err := RecoverRotation(store, configDir, installationSecret)
	if err != nil || !recovered {
		t.Fatalf("RecoverRotation() = %t, %v; want true, nil", recovered, err)
	}
	recovered, err = RecoverRotation(store, configDir, installationSecret)
	if err != nil || recovered {
		t.Fatalf("second RecoverRotation() = %t, %v; want false, nil", recovered, err)
	}
	activeArmor, err := LoadPrivateArmor(configDir, installationSecret)
	if err != nil || activeArmor != newKey.PrivateArmor {
		t.Fatalf("active private key = %q, err=%v", activeArmor, err)
	}
	storedBody, _, err := func() ([]byte, string, error) {
		var body []byte
		var algorithm string
		err := store.QueryRow(`SELECT body_enc, body_alg FROM security_reports WHERE tracking_id = ?`, "sec_rotation").Scan(&body, &algorithm)
		return body, algorithm, err
	}()
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptMessage(storedBody, newKey.Entity)
	if err != nil || string(plain) != body {
		t.Fatalf("stored report after recovery = %q, err=%v", plain, err)
	}
	if _, err := DecryptMessage(storedBody, oldKey.Entity); err == nil {
		t.Fatal("stored report remained decryptable with previous key")
	}
	metadata, found, err := ReadRotationMetadata(store)
	if err != nil || !found || metadata.Fingerprint != newKey.Fingerprint || metadata.LastRotatedAt == nil {
		t.Fatalf("rotation metadata = %+v, found=%t, err=%v", metadata, found, err)
	}
	oldArmor, err := LoadArchivedPrivateArmor(configDir, oldKey.Fingerprint, installationSecret)
	if err != nil || oldArmor != oldKey.PrivateArmor {
		t.Fatalf("archived previous private key = %q, err=%v", oldArmor, err)
	}
}

func TestPGPRotationReportFailureRollsBackMetadataAndBody(t *testing.T) {
	store := openMemDB(t)
	configDir := t.TempDir()
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	oldKey, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypair(configDir, oldKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := InsertRecord(store, oldKey.Fingerprint, oldKey.CreatedAt, oldKey.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	badCiphertext := []byte("not an armored encrypted report")
	if _, err := store.Exec(`INSERT INTO security_reports (tracking_id, id_window, severity, component, status, body_enc, body_alg, token_hash) VALUES (?, 1, 'high', 'component', 'received', ?, 'pgp', 'hash')`, "sec_broken", badCiphertext); err != nil {
		t.Fatal(err)
	}
	newKey, err := Rotate("ipgaze", "security@example.com", oldKey.Entity)
	if err != nil {
		t.Fatal(err)
	}
	if err := StageRotation(configDir, newKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := CommitRotation(context.Background(), store, newKey, oldKey.Fingerprint, oldKey.Entity, time.Now()); err == nil {
		t.Fatal("CommitRotation accepted a corrupt stored report")
	}
	metadata, found, err := ReadRotationMetadata(store)
	if err != nil || !found || metadata.Fingerprint != oldKey.Fingerprint {
		t.Fatalf("metadata after failed transaction = %+v, found=%t, err=%v", metadata, found, err)
	}
	var stored []byte
	if err := store.QueryRow(`SELECT body_enc FROM security_reports WHERE tracking_id = ?`, "sec_broken").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, badCiphertext) {
		t.Fatal("failed transaction changed stored report bytes")
	}
	recovered, err := RecoverRotation(store, configDir, installationSecret)
	if err != nil || recovered {
		t.Fatalf("pre-commit recovery = %t, %v; want false, nil", recovered, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, SecurityDirName, stagedPublicKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("uncommitted staged public key remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configDir, SecurityDirName, privateKeyFile)); err != nil {
		t.Fatalf("old active private key missing after failed transaction: %v", err)
	}
}

func TestCommittedRotationRecoversAfterPrivateRename(t *testing.T) {
	store := openMemDB(t)
	configDir := t.TempDir()
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	oldKey, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypair(configDir, oldKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := InsertRecord(store, oldKey.Fingerprint, oldKey.CreatedAt, oldKey.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	newKey, err := Rotate("ipgaze", "security@example.com", oldKey.Entity)
	if err != nil {
		t.Fatal(err)
	}
	if err := StageRotation(configDir, newKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Now().UTC().Truncate(time.Second)
	if err := CommitRotation(context.Background(), store, newKey, oldKey.Fingerprint, oldKey.Entity, rotatedAt); err != nil {
		t.Fatal(err)
	}
	if err := ArchiveCurrentKeypair(configDir, oldKey.Fingerprint, rotatedAt.Add(RotationGrace)); err != nil {
		t.Fatal(err)
	}
	securityDir := filepath.Join(configDir, SecurityDirName)
	if err := os.Rename(filepath.Join(securityDir, stagedPrivateKeyFile), filepath.Join(securityDir, privateKeyFile)); err != nil {
		t.Fatal(err)
	}
	recovered, err := RecoverRotation(store, configDir, installationSecret)
	if err != nil || !recovered {
		t.Fatalf("partial rename recovery = %t, %v; want true, nil", recovered, err)
	}
	activeArmor, err := LoadPrivateArmor(configDir, installationSecret)
	if err != nil || activeArmor != newKey.PrivateArmor {
		t.Fatalf("recovered active private key = %q, err=%v", activeArmor, err)
	}
	oldArmor, err := LoadArchivedPrivateArmor(configDir, oldKey.Fingerprint, installationSecret)
	if err != nil || oldArmor != oldKey.PrivateArmor {
		t.Fatalf("recovered archived private key = %q, err=%v", oldArmor, err)
	}
}

func TestAdoptPublicKeyMetadataFromActiveKey(t *testing.T) {
	store := openMemDB(t)
	configDir := t.TempDir()
	keypair, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypair(configDir, keypair, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	wantCreated, wantExpires, err := PublicKeyTimes(keypair.Entity)
	if err != nil {
		t.Fatal(err)
	}
	if err := AdoptPublicKeyMetadata(store, configDir); err != nil {
		t.Fatal(err)
	}
	metadata, found, err := ReadRotationMetadata(store)
	if err != nil || !found || metadata.Fingerprint != keypair.Fingerprint || !metadata.CreatedAt.Equal(wantCreated) || !metadata.ExpiresAt.Equal(wantExpires) {
		t.Fatalf("adopted metadata = %+v, found=%t, err=%v", metadata, found, err)
	}
}

func TestEncryptAndStoreSecurityReportUsesMetadataMatchedKey(t *testing.T) {
	store := openMemDB(t)
	configDir := t.TempDir()
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	keypair, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypair(configDir, keypair, installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := InsertRecord(store, keypair.Fingerprint, keypair.CreatedAt, keypair.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	const plaintext = "private report details"
	ciphertext, err := EncryptAndStoreSecurityReport(context.Background(), store, filepath.Join(configDir, SecurityDirName, publicKeyFile), []byte(plaintext), security.SecurityReportMetadata{
		TrackingID: "sec_atomic_report", IDWindow: 1, ResearcherLanguage: "en", Severity: "high", Component: "api", CreditPreference: "no", AccessTokenHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := DecryptMessage(ciphertext, keypair.Entity)
	if err != nil || string(decrypted) != plaintext {
		t.Fatalf("new report decrypt = %q, err=%v", decrypted, err)
	}
	var storedCiphertext []byte
	var algorithm string
	if err := store.QueryRow(`SELECT body_enc, body_alg FROM security_reports WHERE tracking_id = ?`, "sec_atomic_report").Scan(&storedCiphertext, &algorithm); err != nil {
		t.Fatal(err)
	}
	if algorithm != "pgp" || !bytes.Equal(storedCiphertext, ciphertext) {
		t.Fatalf("stored report algorithm=%q ciphertext matches=%t", algorithm, bytes.Equal(storedCiphertext, ciphertext))
	}
}

func TestEncryptAndStoreSecurityReportRejectsKeyMetadataMismatch(t *testing.T) {
	store := openMemDB(t)
	configDir := t.TempDir()
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	metadataKey, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	fileKey, err := Generate("ipgaze", "security@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypair(configDir, fileKey, installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := InsertRecord(store, metadataKey.Fingerprint, metadataKey.CreatedAt, metadataKey.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	_, err = EncryptAndStoreSecurityReport(context.Background(), store, filepath.Join(configDir, SecurityDirName, publicKeyFile), []byte("private report details"), security.SecurityReportMetadata{
		TrackingID: "sec_unmatched_report", IDWindow: 1, ResearcherLanguage: "en", Severity: "high", Component: "api", CreditPreference: "no", AccessTokenHash: "hash",
	})
	if !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("key mismatch error = %v, want ErrRotationInProgress", err)
	}
	var count int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id = ?`, "sec_unmatched_report").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("mismatched-key report count = %d, want 0", count)
	}
}
