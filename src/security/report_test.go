package security

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestSanitizeReportComponent(t *testing.T) {
	if got := SanitizeReportComponent("  api\n\x00gateway  "); got != "apigateway" {
		t.Errorf("SanitizeReportComponent() = %q, want control characters removed", got)
	}
	long := strings.Repeat("界", 121)
	if got := SanitizeReportComponent(long); got != strings.Repeat("界", 120) {
		t.Errorf("SanitizeReportComponent() rune length = %d, want 120", len([]rune(got)))
	}
}

func TestStoreSecurityReportRejectsInvalidInput(t *testing.T) {
	if err := StoreSecurityReport(nil, SecurityReportMetadata{}); err == nil {
		t.Fatal("StoreSecurityReport(nil) succeeded")
	}
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	if err := StoreSecurityReport(db, SecurityReportMetadata{TrackingID: "sec_invalid", Ciphertext: []byte("encrypted"), Severity: "HIGH"}); err == nil {
		t.Fatal("StoreSecurityReport accepted invalid severity and empty encryption metadata")
	}
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_plain_credit", Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm",
		Severity: "high", CreditName: "Private Reporter",
	}); err == nil {
		t.Fatal("StoreSecurityReport accepted plaintext researcher credit")
	}
}

func TestStoreSecurityReportKeepsCreditNameNullWhenNotProvided(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	for _, preference := range []string{"anon", "no"} {
		trackingID := "sec_credit_" + preference
		if err := StoreSecurityReport(db, SecurityReportMetadata{
			TrackingID: trackingID, Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm",
			Severity: "low", CreditPreference: preference,
		}); err != nil {
			t.Fatalf("StoreSecurityReport(%s): %v", preference, err)
		}
		var stored sql.NullString
		if err := db.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored.Valid {
			t.Errorf("credit_name for %s preference = %q, want NULL", preference, stored.String)
		}
	}
}

func TestSecurityCreditEncryptionAndLegacyMigration(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	key := bytes.Repeat([]byte{7}, 32)
	encrypted, err := EncryptSecurityCredit(key, "Researcher Name")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encrypted, "Researcher Name") {
		t.Fatal("encrypted credit contains the plaintext name")
	}
	decrypted, err := DecryptSecurityCredit(key, encrypted)
	if err != nil || decrypted != "Researcher Name" {
		t.Fatalf("DecryptSecurityCredit() = %q, %v", decrypted, err)
	}
	if _, err := DecryptSecurityCredit(key, "Researcher Name"); err == nil {
		t.Fatal("DecryptSecurityCredit accepted a plaintext legacy value")
	}
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_legacy_credit", Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm",
		Severity: "high", CreditPreference: "real_name", CreditName: "Legacy Name",
	}); err == nil {
		t.Fatal("StoreSecurityReport accepted a plaintext legacy credit")
	}
	if _, err := db.Exec(`INSERT INTO security_reports
		(tracking_id, id_window, severity, component, body_enc, body_alg, token_hash, credit_pref, credit_name)
		VALUES ('sec_legacy_credit', 0, 'high', 'api', 'encrypted', 'aes-256-gcm', 'token',
		 'name', 'Legacy Name')`); err != nil {
		t.Fatal(err)
	}
	if err := EncryptLegacySecurityCredits(db, key); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = ?`, "sec_legacy_credit").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "Legacy Name") {
		t.Fatalf("legacy credit remains in plaintext: %q", stored)
	}
	decrypted, err = DecryptSecurityCredit(key, stored)
	if err != nil || decrypted != "Legacy Name" {
		t.Fatalf("migrated credit decrypt = %q, %v", decrypted, err)
	}
	if _, err := db.Exec(`INSERT INTO security_reports
		(tracking_id, id_window, severity, component, body_enc, body_alg, token_hash, credit_pref, credit_name)
		VALUES ('sec_invalid_credit', 0, 'high', 'api', 'encrypted', 'aes-256-gcm', 'token',
		 'name', 'enc:v1:invalid')`); err != nil {
		t.Fatal(err)
	}
	if err := EncryptLegacySecurityCredits(db, key); err == nil {
		t.Fatal("legacy migration accepted a malformed encrypted credit")
	}
	var malformed string
	if err := db.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = ?`, "sec_invalid_credit").Scan(&malformed); err != nil {
		t.Fatal(err)
	}
	if malformed != "enc:v1:invalid" {
		t.Fatalf("malformed encrypted credit changed during migration: %q", malformed)
	}
}

func TestReencryptSecurityReports(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	oldKey := bytes.Repeat([]byte{1}, 32)
	newKey := bytes.Repeat([]byte{2}, 32)
	plain := []byte("private report body")
	ciphertext, err := EncryptWithSecret(oldKey, plain, "security-reports")
	if err != nil {
		t.Fatal(err)
	}
	credit, err := EncryptSecurityCredit(oldKey, "Researcher")
	if err != nil {
		t.Fatal(err)
	}
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_rotation", Ciphertext: ciphertext, Encryption: "aes-256-gcm", Severity: "high",
		CreditPreference: "real_name", CreditName: credit,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReencryptSecurityReports(db, oldKey, newKey); err != nil {
		t.Fatal(err)
	}
	var rotated []byte
	if err := db.QueryRow(`SELECT body_enc FROM security_reports WHERE tracking_id = ?`, "sec_rotation").Scan(&rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptWithSecret(oldKey, rotated, "security-reports"); err == nil {
		t.Fatal("report remained decryptable with old key")
	}
	decrypted, err := DecryptWithSecret(newKey, rotated, "security-reports")
	if err != nil || string(decrypted) != string(plain) {
		t.Fatalf("rotated report decrypt = %q, %v", decrypted, err)
	}
	var rotatedCredit string
	if err := db.QueryRow(`SELECT credit_name FROM security_reports WHERE tracking_id = ?`, "sec_rotation").Scan(&rotatedCredit); err != nil {
		t.Fatal(err)
	}
	decryptedCredit, err := DecryptSecurityCredit(newKey, rotatedCredit)
	if err != nil || decryptedCredit != "Researcher" {
		t.Fatalf("rotated credit decrypt = %q, %v", decryptedCredit, err)
	}
	if _, err := DecryptSecurityCredit(oldKey, rotatedCredit); err == nil {
		t.Fatal("rotated credit remained decryptable with old key")
	}
	if err := ReencryptSecurityReports(db, oldKey, newKey); err != nil {
		t.Fatalf("resumed rotation failed on already re-encrypted report: %v", err)
	}
}

func TestRotateEncryptionKeyDataIsResumableAndReencryptsTokens(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	oldKey := bytes.Repeat([]byte{3}, 32)
	newKey := bytes.Repeat([]byte{4}, 32)
	plainToken := []byte("own_0123456789abcdefghijklmnopqrstuv")
	tokenCiphertext, err := EncryptWithSecret(oldKey, plainToken, "api_tokens")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO owners(id) VALUES('rotation-owner')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO api_tokens(id, owner_id, kind, token_hash, token_prefix, token_last4, token_enc)
		VALUES('rotation-token', 'rotation-owner', 'primary', 'hash', 'own_0123456789', 'qrst', ?)`, base64.StdEncoding.EncodeToString(tokenCiphertext)); err != nil {
		t.Fatal(err)
	}
	body := []byte("private report data")
	bodyCiphertext, err := EncryptWithSecret(oldKey, body, "security-reports")
	if err != nil {
		t.Fatal(err)
	}
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_key_rotation", Ciphertext: bodyCiphertext, Encryption: "aes-256-gcm", Severity: "high",
	}); err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Now().UTC()
	if err := RotateEncryptionKeyData(db, oldKey, newKey, rotatedAt); err != nil {
		t.Fatalf("rotate encrypted data: %v", err)
	}
	var storedToken string
	if err := db.QueryRow(`SELECT token_enc FROM api_tokens WHERE id = 'rotation-token'`).Scan(&storedToken); err != nil {
		t.Fatal(err)
	}
	storedBytes, err := base64.StdEncoding.DecodeString(storedToken)
	if err != nil {
		t.Fatal(err)
	}
	decryptedToken, err := DecryptWithSecret(newKey, storedBytes, "api_tokens")
	if err != nil || !bytes.Equal(decryptedToken, plainToken) {
		t.Fatalf("re-encrypted token = %q, %v", decryptedToken, err)
	}
	if err := RotateEncryptionKeyData(db, oldKey, newKey, rotatedAt.Add(time.Minute)); err != nil {
		t.Fatalf("resume rotation: %v", err)
	}
	var wrappedPrevious string
	if err := db.QueryRow(`SELECT value FROM app_secrets WHERE name = 'encryption_key_previous'`).Scan(&wrappedPrevious); err != nil {
		t.Fatal(err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(wrappedPrevious)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := DecryptWithSecret(newKey, wrapped, "app-secrets:encryption_key_previous")
	if err != nil || !bytes.Equal(previous, oldKey) {
		t.Fatalf("wrapped old key = %x, %v", previous, err)
	}
}

func TestHasPreviousEncryptionKeyRetiresExpiredRowsAndAllowsRotation(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	oldKey := bytes.Repeat([]byte{5}, 32)
	newKey := bytes.Repeat([]byte{6}, 32)
	thirdKey := bytes.Repeat([]byte{7}, 32)
	rotatedAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	if err := RotateEncryptionKeyData(db, oldKey, newKey, rotatedAt); err != nil {
		t.Fatalf("first rotation: %v", err)
	}
	active, err := hasPreviousEncryptionKeyAt(db, rotatedAt.Add(29*24*time.Hour))
	if err != nil || !active {
		t.Fatalf("previous key active before expiry = %v, %v; want true", active, err)
	}
	active, err = hasPreviousEncryptionKeyAt(db, rotatedAt.Add(31*24*time.Hour))
	if err != nil || active {
		t.Fatalf("previous key active after expiry = %v, %v; want false", active, err)
	}
	var remaining int
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name IN ('encryption_key_previous', 'encryption_key_previous_until')`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expired grace rows remaining = %d, want 0", remaining)
	}
	if err := RotateEncryptionKeyData(db, newKey, thirdKey, rotatedAt.Add(31*24*time.Hour)); err != nil {
		t.Fatalf("rotation after grace expiry: %v", err)
	}
}

func TestUpdateSecurityReportTriage(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_triage", Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm", Severity: "high",
	}); err != nil {
		t.Fatal(err)
	}
	disclosure := time.Date(2027, time.February, 3, 0, 0, 0, 0, time.UTC)
	closed := time.Date(2027, time.February, 3, 12, 0, 0, 0, time.UTC)
	if err := UpdateSecurityReportTriage(db, "sec_triage", "disclosed", "  Fix released\x00\nThank you. ", &disclosure, closed); err != nil {
		t.Fatal(err)
	}
	var status, comment, disclosureDate string
	var disclosedYear int
	var closedUnix int64
	if err := db.QueryRow(`SELECT status, researcher_comment, disclosed_year, strftime('%Y-%m-%d', disclosure_date), closed_at FROM security_reports WHERE tracking_id = ?`, "sec_triage").Scan(&status, &comment, &disclosedYear, &disclosureDate, &closedUnix); err != nil {
		t.Fatal(err)
	}
	if status != "disclosed" || comment != "Fix released\nThank you." || disclosedYear != 2027 || disclosureDate != "2027-02-03" || closedUnix != closed.Unix() {
		t.Errorf("triage row = (%q, %q, %d, %s, %d), unexpected values", status, comment, disclosedYear, disclosureDate, closedUnix)
	}
	if err := UpdateSecurityReportTriage(db, "sec_triage", "unknown", "", nil, closed); err == nil {
		t.Fatal("invalid report status was accepted")
	}
	if err := UpdateSecurityReportTriage(db, "sec_missing", "received", "", nil, closed); err == nil {
		t.Fatal("unknown report ID was accepted")
	}
}

func TestUpdateSecurityReportPersistsDisclosureCreditAtomically(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	key := bytes.Repeat([]byte{9}, 32)
	encryptedName, err := EncryptSecurityCredit(key, "Researcher")
	if err != nil {
		t.Fatal(err)
	}
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_thanks", Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm",
		Severity: "high", CreditPreference: "real_name", CreditName: encryptedName,
	}); err != nil {
		t.Fatal(err)
	}
	status := "disclosed"
	disclosedAt := time.Date(2026, time.July, 2, 23, 30, 0, 0, time.FixedZone("UTC-4", -4*60*60))
	if _, _, err := UpdateSecurityReportWithCreditKey(db, "sec_thanks", &status, nil, nil, disclosedAt, key); err != nil {
		t.Fatalf("disclose report: %v", err)
	}
	if _, _, err := UpdateSecurityReportWithCreditKey(db, "sec_thanks", &status, nil, nil, disclosedAt, key); err != nil {
		t.Fatalf("repeat disclosure update: %v", err)
	}
	var credit, severity, date string
	var rows int
	if err := db.QueryRow(`SELECT credit, severity, CAST(strftime('%Y-%m-%d', disclosed_on) AS TEXT) FROM security_thanks WHERE tracking_id = ?`, "sec_thanks").Scan(&credit, &severity, &date); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM security_thanks WHERE tracking_id = ?`, "sec_thanks").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if credit != "Researcher" || severity != "high" || date != "2026-07-03" || rows != 1 {
		t.Fatalf("acknowledgment = (%q, %q, %q), rows=%d, want public credit, severity, UTC date, one row", credit, severity, date, rows)
	}
}

func TestUpdateDisclosedSecurityReportPreservesDisclosureYear(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_disclosed_year", Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm", Severity: "high",
	}); err != nil {
		t.Fatal(err)
	}
	disclosure := time.Date(2027, time.February, 3, 0, 0, 0, 0, time.UTC)
	status := "disclosed"
	comment := "Patch released"
	if _, _, err := UpdateSecurityReport(db, "sec_disclosed_year", &status, &comment, &disclosure, disclosure); err != nil {
		t.Fatal(err)
	}
	comment = "Follow-up note"
	if _, _, err := UpdateSecurityReport(db, "sec_disclosed_year", nil, &comment, nil, disclosure.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var year int
	if err := db.QueryRow(`SELECT disclosed_year FROM security_reports WHERE tracking_id = ?`, "sec_disclosed_year").Scan(&year); err != nil {
		t.Fatal(err)
	}
	if year != 2027 {
		t.Fatalf("disclosed_year after comment update = %d, want 2027", year)
	}
}

func TestUpdateSecurityReportAssignsValidatedCVE(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	if err := StoreSecurityReport(db, SecurityReportMetadata{TrackingID: "sec_cve", Ciphertext: []byte("encrypted"), Encryption: "aes-256-gcm", Severity: "high", ResearcherLanguage: "fr"}); err != nil {
		t.Fatal(err)
	}
	cve := "CVE-2026-12345"
	severity := "critical"
	if _, _, err := UpdateSecurityReport(db, "sec_cve", nil, nil, nil, time.Now(), &cve, &severity); err != nil {
		t.Fatal(err)
	}
	var stored, storedSeverity, language string
	if err := db.QueryRow(`SELECT cve_id, severity, researcher_language FROM security_reports WHERE tracking_id = ?`, "sec_cve").Scan(&stored, &storedSeverity, &language); err != nil || stored != cve || storedSeverity != severity || language != "fr" {
		t.Fatalf("stored CVE/severity/language = %q/%q/%q, %v", stored, storedSeverity, language, err)
	}
	bad := "CVE-26-1"
	if _, _, err := UpdateSecurityReport(db, "sec_cve", nil, nil, nil, time.Now(), &bad); err == nil {
		t.Fatal("malformed CVE was accepted")
	}
}

func TestValidateSecurityIDWindowsAndRotation(t *testing.T) {
	now := time.Unix(4*securityIDWindow+123, 0)
	current := []byte("current installation secret")
	previous := []byte("previous installation secret")
	cases := []struct {
		name      string
		candidate string
		want      bool
	}{
		{name: "current window", candidate: SecurityID(current, now.Unix()), want: true},
		{name: "previous window", candidate: SecurityID(current, now.Add(-time.Duration(securityIDWindow)*time.Second).Unix()), want: true},
		{name: "previous rotated secret", candidate: SecurityID(previous, now.Unix()), want: true},
		{name: "older window rejected", candidate: SecurityID(current, now.Add(-2*time.Duration(securityIDWindow)*time.Second).Unix()), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateSecurityID(current, previous, tc.candidate, now); got != tc.want {
				t.Errorf("ValidateSecurityID() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestSecurityReportTokenOneUsePerDay(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	ciphertext, err := EncryptWithSecret(bytes.Repeat([]byte{3}, 32), []byte("encrypted report"), "security-reports")
	if err != nil {
		t.Fatal(err)
	}
	trackingID, err := NewSecurityTrackingID()
	if err != nil {
		t.Fatal(err)
	}
	token, tokenHash, err := NewSecurityAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: trackingID, Ciphertext: ciphertext, Encryption: "aes-256-gcm",
		Severity: "high", AffectedComponent: "api", CreditPreference: "anonymous",
		AccessTokenHash: tokenHash,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 6, 12, 0, 0, 0, time.UTC)
	validated, err := ValidateSecurityAccessToken(db, trackingID, token, now)
	if err != nil || validated.Status != "Received" {
		t.Fatalf("read-only token validation = (%#v, %v), want Received", validated, err)
	}
	status, err := ConsumeSecurityAccessToken(db, trackingID, token, now)
	if err != nil || status.Status != "Received" {
		t.Fatalf("first status access = (%#v, %v), want Received", status, err)
	}
	if _, err := ConsumeSecurityAccessToken(db, trackingID, token, now.Add(time.Hour)); err == nil {
		t.Fatal("same-day token reuse succeeded")
	}
	if _, err := ConsumeSecurityAccessToken(db, trackingID, token, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("next-day token access failed: %v", err)
	}
}

func TestLoadSecurityReportPayloadReturnsEncryptedBytes(t *testing.T) {
	db := openMemDB(t)
	defer func() { _ = db.Close() }()
	ciphertext := []byte("opaque encrypted bytes")
	if err := StoreSecurityReport(db, SecurityReportMetadata{
		TrackingID: "sec_0123456789abcdef", Ciphertext: ciphertext, Encryption: "pgp", Severity: "high",
	}); err != nil {
		t.Fatal(err)
	}
	got, encryption, err := LoadSecurityReportPayload(db, "sec_0123456789abcdef")
	if err != nil {
		t.Fatalf("LoadSecurityReportPayload() error = %v", err)
	}
	if string(got) != string(ciphertext) || encryption != "pgp" {
		t.Fatalf("payload = %q, encryption = %q", got, encryption)
	}
}
