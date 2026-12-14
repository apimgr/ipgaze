package security

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/apimgr/ipgaze/src/common/i18n"
	dbstore "github.com/apimgr/ipgaze/src/db"
)

const securityIDWindow = int64(48 * time.Hour / time.Second)

const securityCreditPrefix = "enc:v1:"

const (
	securityCreditMigrationTimeout = 5 * time.Minute
	reportReencryptionTimeout      = 30 * time.Second
)

// SecurityID returns the rotating security.txt token for the current 48-hour
// window. The output is deliberately short because it is published in a URL.
func SecurityID(secret []byte, unixSeconds int64) string {
	window := unixSeconds / securityIDWindow
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "%d", window)
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// CurrentSecurityID loads the persisted installation secret and computes the
// token for the current 48-hour window.
func CurrentSecurityID(db *dbstore.Store, now time.Time) (string, error) {
	secret, err := GetOrCreateSecret(db, SecretInstallationSecret)
	if err != nil {
		return "", err
	}
	return SecurityID(secret, now.Unix()), nil
}

// IsValidSecurityID validates a published token against current and live
// previous installation secrets.
func IsValidSecurityID(db *dbstore.Store, candidate string, now time.Time) (bool, error) {
	_, valid, err := SecurityIDWindow(db, candidate, now)
	return valid, err
}

// SecurityIDWindow returns the validated security-id's 48-hour window index.
func SecurityIDWindow(db *dbstore.Store, candidate string, now time.Time) (int64, bool, error) {
	if len(candidate) != 16 {
		return 0, false, nil
	}
	current, err := GetOrCreateSecret(db, SecretInstallationSecret)
	if err != nil {
		return 0, false, err
	}
	previous, err := PreviousSecret(db, SecretInstallationSecret)
	if err != nil {
		return 0, false, err
	}
	currentWindow := now.Unix() / securityIDWindow
	var matched int64
	var valid byte
	for _, secret := range [][]byte{current, previous} {
		if len(secret) == 0 {
			continue
		}
		for delta := int64(0); delta <= 1; delta++ {
			window := currentWindow - delta
			want := SecurityID(secret, window*securityIDWindow)
			if hmac.Equal([]byte(want), []byte(candidate)) {
				valid = 1
				matched = window
			}
		}
	}
	return matched, valid == 1, nil
}

// ValidateSecurityID accepts the current and previous window for both the
// current secret and the live rotation grace secret.
func ValidateSecurityID(current, previous []byte, candidate string, now time.Time) bool {
	if len(candidate) != 16 {
		return false
	}
	var match byte
	for _, secret := range [][]byte{current, previous} {
		if len(secret) == 0 {
			continue
		}
		for delta := int64(0); delta <= 1; delta++ {
			want := SecurityID(secret, now.Unix()-delta*securityIDWindow)
			if hmac.Equal([]byte(want), []byte(candidate)) {
				match = 1
			}
		}
	}
	return match != 0
}

// NewSecurityTrackingID creates the opaque public identifier for a report.
func NewSecurityTrackingID() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("security: generate report id: %w", err)
	}
	return "sec_" + hex.EncodeToString(raw), nil
}

// NewSecurityAccessToken creates an opaque URL token and its database hash.
func NewSecurityAccessToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("security: generate report access token: %w", err)
	}
	token := hex.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(hash[:]), nil
}

// SecurityReportMetadata is the unencrypted, non-identifying report state.
type SecurityReportMetadata struct {
	TrackingID         string
	IDWindow           int64
	Ciphertext         []byte
	Encryption         string
	ContactCiphertext  []byte
	ResearcherLanguage string
	Severity           string
	Component          string
	AffectedComponent  string
	CVERequested       bool
	CreditPreference   string
	// CreditName is encrypted with the server data key.
	CreditName      string
	ShortCredit     string
	AccessTokenHash string
}

// EncryptSecurityCredit protects a consented researcher name or handle while
// it remains private in the report database. The public acknowledgment page
// decrypts it only after the report is marked disclosed.
func EncryptSecurityCredit(secret []byte, name string) (string, error) {
	if name == "" {
		return "", nil
	}
	ciphertext, err := EncryptWithSecret(secret, []byte(name), "security-report-credit")
	if err != nil {
		return "", fmt.Errorf("security: encrypt researcher credit: %w", err)
	}
	return securityCreditPrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptSecurityCredit decrypts a researcher credit for a report that is
// already public. Plaintext legacy values are rejected and never rendered.
func DecryptSecurityCredit(secret []byte, stored string) (string, error) {
	if !strings.HasPrefix(stored, securityCreditPrefix) {
		return "", errors.New("security: researcher credit is not encrypted")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, securityCreditPrefix))
	if err != nil {
		return "", fmt.Errorf("security: decode researcher credit: %w", err)
	}
	plaintext, err := DecryptWithSecret(secret, ciphertext, "security-report-credit")
	if err != nil {
		return "", fmt.Errorf("security: decrypt researcher credit: %w", err)
	}
	return string(plaintext), nil
}

// EncryptLegacySecurityCredits upgrades pre-encryption credit names in place.
// Startup calls this before serving requests so existing names are not left
// in plaintext at rest.
func EncryptLegacySecurityCredits(db *dbstore.Store, secret []byte) error {
	if db == nil || len(secret) == 0 {
		return errors.New("security: invalid researcher-credit migration input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), securityCreditMigrationTimeout)
	defer cancel()
	return db.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id, credit_name FROM security_reports WHERE credit_name != ''`)
		if err != nil {
			return fmt.Errorf("security: read legacy researcher credits: %w", err)
		}
		type legacyCredit struct{ trackingID, name string }
		var credits []legacyCredit
		for rows.Next() {
			var credit legacyCredit
			if err := rows.Scan(&credit.trackingID, &credit.name); err != nil {
				_ = rows.Close()
				return fmt.Errorf("security: read legacy researcher credit: %w", err)
			}
			credits = append(credits, credit)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("security: iterate legacy researcher credits: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("security: close legacy researcher credits: %w", err)
		}
		for _, credit := range credits {
			if strings.HasPrefix(credit.name, securityCreditPrefix) {
				if _, err := DecryptSecurityCredit(secret, credit.name); err != nil {
					return fmt.Errorf("security: existing researcher credit cannot be decrypted: %w", err)
				}
				continue
			}
			encrypted, err := EncryptSecurityCredit(secret, credit.name)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET credit_name = ? WHERE tracking_id = ?`, encrypted, credit.trackingID); err != nil {
				return fmt.Errorf("security: encrypt legacy researcher credit: %w", err)
			}
		}
		return nil
	})
}

// StoreSecurityReport stores encrypted report content and non-identifying
// triage metadata. Names, email addresses, URLs, and report details belong in
// Ciphertext; CreditName is separately encrypted with the server data key.
func StoreSecurityReport(db *dbstore.Store, report SecurityReportMetadata) error {
	if db == nil {
		return errors.New("security: report database unavailable")
	}
	if !validSecuritySeverity(report.Severity) || report.TrackingID == "" || len(report.Ciphertext) == 0 {
		return errors.New("security: invalid report metadata")
	}
	if report.ResearcherLanguage == "" {
		report.ResearcherLanguage = "en"
	}
	if !i18n.IsSupported(report.ResearcherLanguage) {
		return errors.New("security: invalid researcher language")
	}
	if report.CreditName != "" && !strings.HasPrefix(report.CreditName, securityCreditPrefix) {
		return errors.New("security: researcher credit must be encrypted")
	}
	var creditName any
	if report.CreditName != "" {
		creditName = report.CreditName
	}
	creditPreference, ok := canonicalSecurityCreditPreference(report.CreditPreference)
	if !ok {
		return errors.New("security: invalid researcher credit preference")
	}
	component := SanitizeReportComponent(report.Component)
	if component == "" {
		component = SanitizeReportComponent(report.AffectedComponent)
	}
	status := "received"
	cveRequested := 0
	if report.CVERequested {
		cveRequested = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, `INSERT INTO security_reports
		(tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, researcher_language, cve_requested,
		 credit_pref, credit_name, short_credit, token_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, report.TrackingID, report.IDWindow,
		report.Severity, component, status, report.Ciphertext, report.Encryption, nullableBytes(report.ContactCiphertext),
		report.ResearcherLanguage, cveRequested, creditPreference, creditName, report.ShortCredit, report.AccessTokenHash)
	if err != nil {
		return fmt.Errorf("security: store report: %w", err)
	}
	return nil
}

func canonicalSecurityCreditPreference(value string) (string, bool) {
	switch value {
	case "":
		return "no", true
	case "real_name", "name":
		return "name", true
	case "handle":
		return "handle", true
	case "anonymous", "anon":
		return "anon", true
	case "no":
		return "no", true
	default:
		return "", false
	}
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

// LoadSecurityReportPayload returns the encrypted notification payload without
// decrypting or transforming report content.
func LoadSecurityReportPayload(db *dbstore.Store, trackingID string) ([]byte, string, error) {
	if db == nil || trackingID == "" {
		return nil, "", errors.New("security: invalid report export request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var payload []byte
	var encryption string
	if err := db.QueryRowContext(ctx, `SELECT body_enc, body_alg FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&payload, &encryption); err != nil {
		return nil, "", fmt.Errorf("security: load encrypted report payload: %w", err)
	}
	if len(payload) == 0 || (encryption != "pgp" && encryption != "aes-256-gcm") {
		return nil, "", errors.New("security: stored report payload is invalid")
	}
	return payload, encryption, nil
}

// SecurityReportContact contains the encrypted contact fields needed only for
// researcher status notifications. Report content remains separately encrypted.
type SecurityReportContact struct {
	Email         string `json:"email"`
	ResearcherGPG string `json:"researcher_gpg"`
}

// LoadSecurityReportContact decrypts the report's separately encrypted contact
// fields for an operator-authorized status notification.
func LoadSecurityReportContact(db *dbstore.Store, trackingID string, key []byte) (SecurityReportContact, error) {
	if db == nil || len(key) != 32 {
		return SecurityReportContact{}, errors.New("security: invalid report contact lookup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ciphertext []byte
	if err := db.QueryRowContext(ctx, `SELECT contact_enc FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&ciphertext); err != nil {
		return SecurityReportContact{}, fmt.Errorf("security: load report contact: %w", err)
	}
	if len(ciphertext) == 0 {
		return SecurityReportContact{}, sql.ErrNoRows
	}
	plain, err := DecryptWithSecret(key, ciphertext, "security-report-contact")
	if err != nil {
		return SecurityReportContact{}, fmt.Errorf("security: decrypt report contact: %w", err)
	}
	var contact SecurityReportContact
	if err := json.Unmarshal(plain, &contact); err != nil {
		return SecurityReportContact{}, fmt.Errorf("security: parse report contact: %w", err)
	}
	return contact, nil
}

// ReencryptSecurityReports rotates AES-encrypted report bodies in one
// transaction. PGP-encrypted reports are unaffected by the server AES key.
func ReencryptSecurityReports(db *dbstore.Store, oldKey, newKey []byte) error {
	if db == nil || len(oldKey) != 32 || len(newKey) != 32 {
		return errors.New("security: invalid report encryption rotation input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportReencryptionTimeout)
	defer cancel()
	return db.Write(ctx, func(tx *sql.Tx) error {
		return ReencryptSecurityReportsTx(ctx, tx, oldKey, newKey)
	})
}

// ReencryptSecurityReportsTx performs report re-encryption inside a caller's
// transaction so configuration and database changes can be coordinated. ctx
// must be the bounded context used to begin tx so every statement shares its
// transaction deadline.
func ReencryptSecurityReportsTx(ctx context.Context, tx *sql.Tx, oldKey, newKey []byte) error {
	if tx == nil || len(oldKey) != 32 || len(newKey) != 32 {
		return errors.New("security: invalid report encryption rotation input")
	}
	rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc FROM security_reports WHERE body_alg = 'aes-256-gcm'`)
	if err != nil {
		return fmt.Errorf("security: read reports for key rotation: %w", err)
	}
	type encryptedReport struct {
		trackingID string
		ciphertext []byte
	}
	var reports []encryptedReport
	for rows.Next() {
		var report encryptedReport
		if err := rows.Scan(&report.trackingID, &report.ciphertext); err != nil {
			_ = rows.Close()
			return fmt.Errorf("security: scan report for key rotation: %w", err)
		}
		reports = append(reports, report)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("security: iterate reports for key rotation: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("security: close reports for key rotation: %w", err)
	}
	for _, report := range reports {
		plain, err := DecryptWithSecret(oldKey, report.ciphertext, "security-reports")
		if err != nil {
			if _, nextErr := DecryptWithSecret(newKey, report.ciphertext, "security-reports"); nextErr != nil {
				return fmt.Errorf("security: decrypt report %s during key rotation: %w", report.trackingID, nextErr)
			}
			continue
		}
		ciphertext, err := EncryptWithSecret(newKey, plain, "security-reports")
		if err != nil {
			return fmt.Errorf("security: encrypt report %s during key rotation: %w", report.trackingID, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ? WHERE tracking_id = ?`, ciphertext, report.trackingID); err != nil {
			return fmt.Errorf("security: update report %s during key rotation: %w", report.trackingID, err)
		}
	}
	contactRows, err := tx.QueryContext(ctx, `SELECT tracking_id, contact_enc FROM security_reports WHERE contact_enc IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("security: read contacts for key rotation: %w", err)
	}
	type encryptedContact struct {
		trackingID string
		ciphertext []byte
	}
	var contacts []encryptedContact
	for contactRows.Next() {
		var contact encryptedContact
		if err := contactRows.Scan(&contact.trackingID, &contact.ciphertext); err != nil {
			_ = contactRows.Close()
			return fmt.Errorf("security: scan contact for key rotation: %w", err)
		}
		contacts = append(contacts, contact)
	}
	if err := contactRows.Err(); err != nil {
		_ = contactRows.Close()
		return fmt.Errorf("security: iterate contacts for key rotation: %w", err)
	}
	if err := contactRows.Close(); err != nil {
		return fmt.Errorf("security: close contacts for key rotation: %w", err)
	}
	for _, contact := range contacts {
		plain, err := DecryptWithSecret(oldKey, contact.ciphertext, "security-report-contact")
		if err != nil {
			if _, nextErr := DecryptWithSecret(newKey, contact.ciphertext, "security-report-contact"); nextErr != nil {
				return fmt.Errorf("security: decrypt contact for report %s during key rotation: %w", contact.trackingID, nextErr)
			}
			continue
		}
		ciphertext, err := EncryptWithSecret(newKey, plain, "security-report-contact")
		if err != nil {
			return fmt.Errorf("security: encrypt contact for report %s during key rotation: %w", contact.trackingID, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET contact_enc = ? WHERE tracking_id = ?`, ciphertext, contact.trackingID); err != nil {
			return fmt.Errorf("security: update contact for report %s during key rotation: %w", contact.trackingID, err)
		}
	}
	creditRows, err := tx.QueryContext(ctx, `SELECT tracking_id, credit_name FROM security_reports
		WHERE credit_name != '' AND credit_name LIKE ?`, securityCreditPrefix+"%")
	if err != nil {
		return fmt.Errorf("security: read credits for key rotation: %w", err)
	}
	type encryptedCredit struct{ trackingID, ciphertext string }
	var credits []encryptedCredit
	for creditRows.Next() {
		var credit encryptedCredit
		if err := creditRows.Scan(&credit.trackingID, &credit.ciphertext); err != nil {
			_ = creditRows.Close()
			return fmt.Errorf("security: read credit for key rotation: %w", err)
		}
		credits = append(credits, credit)
	}
	if err := creditRows.Err(); err != nil {
		_ = creditRows.Close()
		return fmt.Errorf("security: iterate credits for key rotation: %w", err)
	}
	if err := creditRows.Close(); err != nil {
		return fmt.Errorf("security: close credits for key rotation: %w", err)
	}
	for _, credit := range credits {
		name, err := DecryptSecurityCredit(oldKey, credit.ciphertext)
		if err != nil {
			if _, nextErr := DecryptSecurityCredit(newKey, credit.ciphertext); nextErr != nil {
				return fmt.Errorf("security: decrypt credit for key rotation: %w", nextErr)
			}
			continue
		}
		encrypted, err := EncryptSecurityCredit(newKey, name)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET credit_name = ? WHERE tracking_id = ?`, encrypted, credit.trackingID); err != nil {
			return fmt.Errorf("security: rotate encrypted credit: %w", err)
		}
	}
	return nil
}

// RotateEncryptionKeyData atomically records the wrapped previous key and
// re-encrypts all database values that use the server AES key. Re-running it
// with the same staged key is safe after an interrupted file activation.
func RotateEncryptionKeyData(db *dbstore.Store, oldKey, newKey []byte, now time.Time) error {
	if db == nil || len(oldKey) != 32 || len(newKey) != 32 {
		return errors.New("security: invalid encryption key rotation input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportReencryptionTimeout)
	defer cancel()
	until := now.UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	updatedAt := now.UTC().Format(time.RFC3339Nano)
	return db.Write(ctx, func(tx *sql.Tx) error {
		var previousEncoded string
		previousErr := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = 'encryption_key_previous'`).Scan(&previousEncoded)
		if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
			return fmt.Errorf("security: read previous encryption key: %w", previousErr)
		}
		if previousErr == nil {
			var previousUntil string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = 'encryption_key_previous_until'`).Scan(&previousUntil); err != nil {
				return fmt.Errorf("security: read previous encryption key expiry: %w", err)
			}
			expires, parseErr := time.Parse(time.RFC3339Nano, previousUntil)
			if parseErr != nil {
				return fmt.Errorf("security: parse previous encryption key expiry: %w", parseErr)
			}
			if !now.Before(expires) {
				if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous', 'encryption_key_previous_until')`); err != nil {
					return fmt.Errorf("security: retire expired previous encryption key: %w", err)
				}
				previousErr = sql.ErrNoRows
			} else {
				wrapped, decodeErr := base64.StdEncoding.DecodeString(previousEncoded)
				if decodeErr != nil {
					return fmt.Errorf("security: decode previous encryption key: %w", decodeErr)
				}
				previous, decryptErr := DecryptWithSecret(newKey, wrapped, "app-secrets:encryption_key_previous")
				if decryptErr != nil || !hmac.Equal(previous, oldKey) {
					return errors.New("security: an earlier encryption key rotation is still active")
				}
			}
		}
		if errors.Is(previousErr, sql.ErrNoRows) {
			wrapped, encryptErr := EncryptWithSecret(newKey, oldKey, "app-secrets:encryption_key_previous")
			if encryptErr != nil {
				return fmt.Errorf("security: wrap previous encryption key: %w", encryptErr)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES('encryption_key_previous', ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, base64.StdEncoding.EncodeToString(wrapped), updatedAt); err != nil {
				return fmt.Errorf("security: save previous encryption key: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES('encryption_key_previous_until', ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, until, updatedAt); err != nil {
				return fmt.Errorf("security: save previous encryption key expiry: %w", err)
			}
		}
		if err := ReencryptSecurityReportsTx(ctx, tx, oldKey, newKey); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+db.APITokenIDColumn()+`, token_enc FROM api_tokens`)
		if err != nil {
			return fmt.Errorf("security: read owner tokens for key rotation: %w", err)
		}
		type tokenRecord struct{ id, ciphertext string }
		var tokens []tokenRecord
		for rows.Next() {
			var token tokenRecord
			if err := rows.Scan(&token.id, &token.ciphertext); err != nil {
				_ = rows.Close()
				return fmt.Errorf("security: scan owner token for key rotation: %w", err)
			}
			tokens = append(tokens, token)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("security: iterate owner tokens for key rotation: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("security: close owner tokens for key rotation: %w", err)
		}
		for _, token := range tokens {
			ciphertext, err := base64.StdEncoding.DecodeString(token.ciphertext)
			if err != nil {
				return fmt.Errorf("security: decode owner token %s during key rotation: %w", token.id, err)
			}
			plain, err := DecryptWithSecret(oldKey, ciphertext, "api_tokens")
			if err != nil {
				if _, nextErr := DecryptWithSecret(newKey, ciphertext, "api_tokens"); nextErr != nil {
					return fmt.Errorf("security: decrypt owner token %s during key rotation: %w", token.id, nextErr)
				}
				continue
			}
			reencrypted, err := EncryptWithSecret(newKey, plain, "api_tokens")
			if err != nil {
				return fmt.Errorf("security: encrypt owner token %s during key rotation: %w", token.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET token_enc = ? WHERE `+db.APITokenIDColumn()+` = ?`, base64.StdEncoding.EncodeToString(reencrypted), token.id); err != nil {
				return fmt.Errorf("security: update owner token %s during key rotation: %w", token.id, err)
			}
		}
		return nil
	})
}

// HasPreviousEncryptionKey reports whether a prior rotation remains within its
// grace period and retires both grace rows after they expire.
func HasPreviousEncryptionKey(db *dbstore.Store) (bool, error) {
	if db == nil {
		return false, errors.New("security: database is unavailable")
	}
	return hasPreviousEncryptionKeyAt(db, time.Now().UTC())
}

func hasPreviousEncryptionKeyAt(db *dbstore.Store, now time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), reportReencryptionTimeout)
	defer cancel()
	active := false
	err := db.Write(ctx, func(tx *sql.Tx) error {
		var previousEncoded, previousUntil string
		previousErr := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = 'encryption_key_previous'`).Scan(&previousEncoded)
		if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
			return fmt.Errorf("security: inspect previous encryption key: %w", previousErr)
		}
		untilErr := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = 'encryption_key_previous_until'`).Scan(&previousUntil)
		if untilErr != nil && !errors.Is(untilErr, sql.ErrNoRows) {
			return fmt.Errorf("security: inspect previous encryption key expiry: %w", untilErr)
		}
		if errors.Is(previousErr, sql.ErrNoRows) && errors.Is(untilErr, sql.ErrNoRows) {
			return nil
		}
		if errors.Is(previousErr, sql.ErrNoRows) || errors.Is(untilErr, sql.ErrNoRows) {
			return errors.New("security: previous encryption key grace rows are incomplete")
		}
		expires, err := time.Parse(time.RFC3339Nano, previousUntil)
		if err != nil {
			return fmt.Errorf("security: parse previous encryption key expiry: %w", err)
		}
		if now.Before(expires) {
			active = true
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous', 'encryption_key_previous_until')`); err != nil {
			return fmt.Errorf("security: retire expired previous encryption key: %w", err)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return active, nil
}

// UpdateSecurityReportTriage changes only canonical triage fields; encrypted
// report content is never exposed through this maintenance operation.
func UpdateSecurityReportTriage(db *dbstore.Store, trackingID, status, comment string, disclosureDate *time.Time, now time.Time) error {
	comment = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(comment))
	if len([]rune(comment)) > 2000 {
		return errors.New("security: maintainer comment exceeds 2000 characters")
	}
	_, _, err := UpdateSecurityReport(db, trackingID, &status, &comment, disclosureDate, now)
	return err
}

// UpdateSecurityReport applies only the provided researcher-visible fields and
// returns the old and resulting status for audit logging. Status changes may
// advance through the workflow or close a report as Won't Fix, never regress.
func UpdateSecurityReport(db *dbstore.Store, trackingID string, status, comment *string, disclosureDate *time.Time, now time.Time, cveID ...*string) (string, string, error) {
	return updateSecurityReport(db, trackingID, status, comment, disclosureDate, now, nil, cveID...)
}

// UpdateSecurityReportWithCreditKey adds an opted-in acknowledgment atomically
// when the report first transitions to disclosed.
func UpdateSecurityReportWithCreditKey(db *dbstore.Store, trackingID string, status, comment *string, disclosureDate *time.Time, now time.Time, creditKey []byte, cveID ...*string) (string, string, error) {
	return updateSecurityReport(db, trackingID, status, comment, disclosureDate, now, creditKey, cveID...)
}

func updateSecurityReport(db *dbstore.Store, trackingID string, status, comment *string, disclosureDate *time.Time, now time.Time, creditKey []byte, cveID ...*string) (string, string, error) {
	var cve *string
	var severity *string
	if len(cveID) > 0 {
		cve = cveID[0]
	}
	if len(cveID) > 1 {
		severity = cveID[1]
	}
	if db == nil || strings.TrimSpace(trackingID) == "" || status == nil && comment == nil && disclosureDate == nil && cve == nil && severity == nil {
		return "", "", errors.New("security: invalid report update")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var oldStatus, newStatus string
	err := db.Write(ctx, func(tx *sql.Tx) error {
		var err error
		oldStatus, newStatus, err = updateSecurityReportTx(ctx, tx, trackingID, status, comment, disclosureDate, cve, severity, now, creditKey)
		return err
	})
	if err != nil {
		return oldStatus, oldStatus, err
	}
	return oldStatus, newStatus, nil
}

func updateSecurityReportTx(ctx context.Context, tx *sql.Tx, trackingID string, status, comment *string, disclosureDate *time.Time, cveID, severity *string, now time.Time, creditKey []byte) (string, string, error) {
	var oldStatus, oldComment, oldSeverity string
	var oldCVE sql.NullString
	var oldDisclosure sql.NullString
	var oldDisclosedYear sql.NullInt64
	var closed sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT status, COALESCE(researcher_comment, ''), strftime('%Y-%m-%d', disclosure_date), disclosed_year, closed_at, cve_id, severity FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&oldStatus, &oldComment, &oldDisclosure, &oldDisclosedYear, &closed, &oldCVE, &oldSeverity); err != nil {
		return "", "", fmt.Errorf("security: load report for update: %w", err)
	}
	newStatus := oldStatus
	if status != nil {
		newStatus = strings.TrimSpace(*status)
		if !validCanonicalSecurityReportStatus(newStatus) || !securityStatusCanAdvance(oldStatus, newStatus) {
			return oldStatus, oldStatus, errors.New("security: invalid or backward report status transition")
		}
	}
	newComment := oldComment
	if comment != nil {
		newComment = *comment
	}
	newSeverity := oldSeverity
	if severity != nil {
		newSeverity = strings.TrimSpace(*severity)
		if !validSecuritySeverity(newSeverity) {
			return oldStatus, oldStatus, errors.New("security: invalid report severity")
		}
	}
	newCVE := any(nil)
	if oldCVE.Valid {
		newCVE = oldCVE.String
	}
	if cveID != nil {
		value := strings.TrimSpace(*cveID)
		if !validCVEID(value) {
			return oldStatus, oldStatus, errors.New("security: invalid CVE identifier")
		}
		newCVE = value
	}
	var disclosure any
	if disclosureDate != nil {
		disclosure = disclosureDate.UTC().Format("2006-01-02")
	} else if oldDisclosure.Valid {
		disclosure = oldDisclosure.String
	}
	var closedAt any
	if closed.Valid {
		closedAt = closed.Int64
	}
	var disclosedYear any
	if newStatus == "disclosed" || newStatus == "wont_fix" {
		if closedAt == nil {
			closedAt = now.UTC().Unix()
		}
	}
	if newStatus == "disclosed" {
		if value, ok := disclosure.(string); ok {
			if parsed, err := time.Parse("2006-01-02", value); err == nil {
				disclosedYear = parsed.Year()
			}
		}
		if disclosedYear == nil && oldDisclosedYear.Valid {
			disclosedYear = oldDisclosedYear.Int64
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE security_reports SET status = ?, researcher_comment = ?, disclosure_date = ?, closed_at = ?, disclosed_year = ?, cve_id = ?, severity = ?, updated_at = ?
		WHERE tracking_id = ? AND status = ? AND COALESCE(researcher_comment, '') = ?
		AND COALESCE(strftime('%Y-%m-%d', disclosure_date), '') = ?
		AND COALESCE(disclosed_year, 0) = ? AND COALESCE(closed_at, 0) = ?
		AND COALESCE(cve_id, '') = ? AND severity = ?`,
		newStatus, newComment, disclosure, closedAt, disclosedYear, newCVE, newSeverity, now.UTC().Unix(), trackingID,
		oldStatus, oldComment, oldDisclosure.String, oldDisclosedYear.Int64, closed.Int64, oldCVE.String, oldSeverity)
	if err != nil {
		return oldStatus, oldStatus, fmt.Errorf("security: update report: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		if err != nil {
			return oldStatus, oldStatus, fmt.Errorf("security: confirm report update: %w", err)
		}
		return oldStatus, oldStatus, errors.New("security: report changed during update; reload and retry")
	}
	if oldStatus != "disclosed" && newStatus == "disclosed" {
		if err := insertSecurityThanksTx(ctx, tx, trackingID, now, creditKey); err != nil {
			return oldStatus, oldStatus, err
		}
	}
	return oldStatus, newStatus, nil
}

func insertSecurityThanksTx(ctx context.Context, tx *sql.Tx, trackingID string, now time.Time, creditKey []byte) error {
	var preference, severity string
	var encryptedCredit sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT credit_pref, credit_name, severity FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&preference, &encryptedCredit, &severity); err != nil {
		return fmt.Errorf("security: load disclosed report credit: %w", err)
	}
	if preference == "no" {
		return nil
	}
	credit := ""
	switch preference {
	case "name", "handle":
		if !encryptedCredit.Valid || encryptedCredit.String == "" || len(creditKey) != 32 {
			return errors.New("security: disclosed researcher credit is unavailable")
		}
		var err error
		credit, err = DecryptSecurityCredit(creditKey, encryptedCredit.String)
		if err != nil {
			return fmt.Errorf("security: decrypt disclosed researcher credit: %w", err)
		}
	case "anon":
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'
			AND visible = TRUE`).Scan(&count); err != nil {
			return fmt.Errorf("security: count anonymous acknowledgments: %w", err)
		}
		credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
	default:
		return errors.New("security: invalid disclosed researcher credit preference")
	}
	if credit == "" || len([]rune(credit)) > 120 {
		return errors.New("security: disclosed researcher credit is invalid")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO security_thanks (tracking_id, credit, visible, severity, disclosed_on)
		VALUES (?, ?, TRUE, ?, ?) ON CONFLICT(tracking_id) DO NOTHING`, trackingID, credit, severity, now.UTC().Format("2006-01-02")); err != nil {
		return fmt.Errorf("security: store acknowledgment: %w", err)
	}
	return nil
}

// MigrateSecurityThanks copies existing disclosed opt-in credits into the
// retention-independent public acknowledgment table.
func MigrateSecurityThanks(db *dbstore.Store, creditKey []byte) error {
	if db == nil || len(creditKey) != 32 {
		return errors.New("security: invalid acknowledgment migration input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), securityCreditMigrationTimeout)
	defer cancel()
	return db.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT r.tracking_id, COALESCE(r.closed_at, r.created_at) "+
			"FROM security_reports r LEFT JOIN security_thanks t ON t.tracking_id = r.tracking_id "+
			"WHERE r.status = 'disclosed' AND r.credit_pref <> 'no' AND t.tracking_id IS NULL "+
			"ORDER BY COALESCE(r.closed_at, r.created_at), r.tracking_id")
		if err != nil {
			return fmt.Errorf("security: find legacy acknowledgments: %w", err)
		}
		type legacyEntry struct {
			trackingID string
			disclosed  int64
		}
		var entries []legacyEntry
		for rows.Next() {
			var entry legacyEntry
			if err := rows.Scan(&entry.trackingID, &entry.disclosed); err != nil {
				_ = rows.Close()
				return fmt.Errorf("security: read legacy acknowledgment: %w", err)
			}
			entries = append(entries, entry)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("security: iterate legacy acknowledgments: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("security: close legacy acknowledgments: %w", err)
		}
		for _, entry := range entries {
			if err := insertSecurityThanksTx(ctx, tx, entry.trackingID, time.Unix(entry.disclosed, 0).UTC(), creditKey); err != nil {
				return fmt.Errorf("security: migrate acknowledgment %s: %w", entry.trackingID, err)
			}
		}
		return nil
	})
}

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func validCVEID(value string) bool { return cveIDPattern.MatchString(value) }

// ValidCVEID reports whether value uses the canonical CVE-YYYY-NNNN format.
func ValidCVEID(value string) bool { return validCVEID(value) }

// ValidSecuritySeverity reports whether value is a supported report severity.
func ValidSecuritySeverity(value string) bool { return validSecuritySeverity(value) }

func securityStatusCanAdvance(current, next string) bool {
	if current == next {
		return true
	}
	if current == "disclosed" || current == "wont_fix" {
		return false
	}
	if next == "wont_fix" {
		return true
	}
	rank := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4}
	currentRank, currentOK := rank[current]
	nextRank, nextOK := rank[next]
	return currentOK && nextOK && nextRank > currentRank
}

func securityReportStatusTitle(status string) string {
	switch status {
	case "received":
		return "Received"
	case "triaged":
		return "Triaged"
	case "confirmed":
		return "Confirmed"
	case "patching":
		return "Patching"
	case "disclosed":
		return "Disclosed"
	case "wont_fix":
		return "Won't Fix"
	default:
		return status
	}
}

func validCanonicalSecurityReportStatus(status string) bool {
	switch status {
	case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		return true
	default:
		return false
	}
}

// SecurityReportStatus is the public subset displayed to the report owner.
type SecurityReportStatus struct {
	TrackingID        string
	Status            string
	ResearcherComment string
	DisclosureDate    *time.Time
	ClosedAt          *time.Time
}

// ConsumeSecurityAccessToken validates a report token and permits one access
// per UTC day. A closed report remains accessible for 30 days.
func ConsumeSecurityAccessToken(db *dbstore.Store, trackingID, token string, now time.Time) (SecurityReportStatus, error) {
	if db == nil {
		return SecurityReportStatus{}, errors.New("security: report database unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var status SecurityReportStatus
	err := db.Write(ctx, func(tx *sql.Tx) error {
		return consumeSecurityAccessTokenTx(ctx, tx, trackingID, token, now, &status)
	})
	if err != nil {
		return SecurityReportStatus{}, err
	}
	return status, nil
}

// ValidateSecurityAccessToken checks report access without consuming the
// daily allowance. It is used for HEAD responses, which must not mutate state.
func ValidateSecurityAccessToken(db *dbstore.Store, trackingID, token string, now time.Time) (SecurityReportStatus, error) {
	if db == nil {
		return SecurityReportStatus{}, errors.New("security: report database unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var status SecurityReportStatus
	var rawStatus, hash string
	var lastAccessDay, disclosure sql.NullString
	var closed sql.NullInt64
	var comment sql.NullString
	err := db.QueryRowContext(ctx, `SELECT tracking_id, status, researcher_comment, strftime('%Y-%m-%d', disclosure_date),
		closed_at, token_hash, strftime('%Y-%m-%d', token_last_used) FROM security_reports WHERE tracking_id = ?`, trackingID).
		Scan(&status.TrackingID, &rawStatus, &comment, &disclosure, &closed, &hash, &lastAccessDay)
	if err != nil {
		return SecurityReportStatus{}, err
	}
	suppliedHash := sha256.Sum256([]byte(token))
	if !hmac.Equal([]byte(hash), []byte(hex.EncodeToString(suppliedHash[:]))) {
		return SecurityReportStatus{}, errors.New("security: invalid report access token")
	}
	day := now.UTC().Unix() / 86400
	if lastAccessDay.Valid {
		last, parseErr := time.Parse("2006-01-02", lastAccessDay.String)
		if parseErr != nil {
			return SecurityReportStatus{}, errors.New("security: invalid report access date")
		}
		if last.Unix()/86400 >= day {
			return SecurityReportStatus{}, errors.New("security: report token already used today")
		}
	}
	if closed.Valid && now.Unix() > closed.Int64+int64(30*24*time.Hour/time.Second) {
		return SecurityReportStatus{}, errors.New("security: report access expired")
	}
	status.Status = securityReportStatusTitle(rawStatus)
	if comment.Valid {
		status.ResearcherComment = comment.String
	}
	if disclosure.Valid {
		t, parseErr := time.Parse("2006-01-02", disclosure.String)
		if parseErr != nil {
			return SecurityReportStatus{}, fmt.Errorf("security: parse disclosure date: %w", parseErr)
		}
		status.DisclosureDate = &t
	}
	if closed.Valid {
		t := time.Unix(closed.Int64, 0).UTC()
		status.ClosedAt = &t
	}
	return status, nil
}

func consumeSecurityAccessTokenTx(ctx context.Context, tx *sql.Tx, trackingID, token string, now time.Time, status *SecurityReportStatus) error {
	var hash string
	var lastAccessDay sql.NullString
	var disclosure sql.NullString
	var closed sql.NullInt64
	var comment sql.NullString
	var rawStatus string
	err := tx.QueryRowContext(ctx, `SELECT tracking_id, status, researcher_comment, strftime('%Y-%m-%d', disclosure_date),
		closed_at, token_hash, strftime('%Y-%m-%d', token_last_used) FROM security_reports WHERE tracking_id = ?`, trackingID).
		Scan(&status.TrackingID, &rawStatus, &comment, &disclosure, &closed, &hash, &lastAccessDay)
	if err != nil {
		return err
	}
	suppliedHash := sha256.Sum256([]byte(token))
	if !hmac.Equal([]byte(hash), []byte(hex.EncodeToString(suppliedHash[:]))) {
		return errors.New("security: invalid report access token")
	}
	day := now.UTC().Unix() / 86400
	if lastAccessDay.Valid {
		last, parseErr := time.Parse("2006-01-02", lastAccessDay.String)
		if parseErr != nil {
			return errors.New("security: invalid report access date")
		}
		if last.Unix()/86400 >= day {
			return errors.New("security: report token already used today")
		}
	}
	if closed.Valid && now.Unix() > closed.Int64+int64(30*24*time.Hour/time.Second) {
		return errors.New("security: report access expired")
	}
	dayText := time.Unix(day*86400, 0).UTC().Format("2006-01-02")
	result, err := tx.ExecContext(ctx, `UPDATE security_reports SET token_last_used = ?
		WHERE tracking_id = ? AND (token_last_used IS NULL OR token_last_used < ?)`, dayText, trackingID, dayText)
	if err != nil {
		return fmt.Errorf("security: consume report token: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("security: confirm report token use: %w", err)
	}
	if n != 1 {
		return errors.New("security: report token already used today")
	}
	status.Status = securityReportStatusTitle(rawStatus)
	if comment.Valid {
		status.ResearcherComment = comment.String
	}
	if disclosure.Valid {
		t, parseErr := time.Parse("2006-01-02", disclosure.String)
		if parseErr != nil {
			return fmt.Errorf("security: parse disclosure date: %w", parseErr)
		}
		status.DisclosureDate = &t
	}
	if closed.Valid {
		t := time.Unix(closed.Int64, 0).UTC()
		status.ClosedAt = &t
	}
	return nil
}

func validSecuritySeverity(value string) bool {
	switch value {
	case "critical", "high", "medium", "low", "informational":
		return true
	default:
		return false
	}
}

func SanitizeReportComponent(value string) string {
	value = strings.ToValidUTF8(value, "�")
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(value))
	if utf8.RuneCountInString(value) > 120 {
		runes := []rune(value)
		value = string(runes[:120])
	}
	return value
}
