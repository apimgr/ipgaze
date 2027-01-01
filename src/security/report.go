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

const (
	reportReencryptionTimeout = 30 * time.Second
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
	// CreditName is plaintext by specification and public after disclosure.
	CreditName      string
	AccessTokenHash string
}

// SecurityReportTimestamp converts supported SQL timestamp values to UTC.
func SecurityReportTimestamp(value any) (time.Time, error) {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC(), nil
	case []byte:
		return parseSecurityReportTimestamp(string(typed))
	case string:
		return parseSecurityReportTimestamp(typed)
	case nil:
		return time.Time{}, errors.New("security: report timestamp is NULL")
	default:
		return time.Time{}, fmt.Errorf("security: unsupported report timestamp type %T", value)
	}
}

func parseSecurityReportTimestamp(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("security: invalid report timestamp %q", value)
}

// StoreSecurityReport stores encrypted report content and non-identifying
// triage metadata. Names, email addresses, URLs, and report details belong in
// Ciphertext; CreditName is plaintext and published only after disclosure.
func StoreSecurityReport(db *dbstore.Store, report SecurityReportMetadata) error {
	if db == nil {
		return errors.New("security: report database unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return db.Write(ctx, func(tx *sql.Tx) error {
		return StoreSecurityReportTx(ctx, tx, report)
	})
}

// StoreSecurityReportTx stores a report within a caller-owned transaction.
func StoreSecurityReportTx(ctx context.Context, tx *sql.Tx, report SecurityReportMetadata) error {
	if tx == nil {
		return errors.New("security: report transaction unavailable")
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
	report.CreditName = strings.TrimSpace(report.CreditName)
	if !utf8.ValidString(report.CreditName) {
		return errors.New("security: researcher credit is not valid UTF-8")
	}
	if utf8.RuneCountInString(report.CreditName) > 100 {
		return errors.New("security: researcher credit exceeds 100 Unicode characters")
	}
	creditPreference, ok := canonicalSecurityCreditPreference(report.CreditPreference)
	if !ok {
		return errors.New("security: invalid researcher credit preference")
	}
	var creditName any
	switch creditPreference {
	case "name", "handle":
		if report.CreditName == "" {
			return errors.New("security: researcher credit is required for the selected preference")
		}
		creditName = report.CreditName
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
	_, err := tx.ExecContext(ctx, `INSERT INTO security_reports
		(tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, researcher_language, cve_requested,
		 credit_pref, credit_name, token_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, report.TrackingID, report.IDWindow,
		report.Severity, component, status, report.Ciphertext, report.Encryption, nullableBytes(report.ContactCiphertext),
		report.ResearcherLanguage, cveRequested, creditPreference, creditName, report.AccessTokenHash)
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
	return nil
}

// RotateEncryptionKeyData records the wrapped previous key before re-encrypting
// dependent values in resumable batches. Re-running it with the same staged
// key is safe after an interrupted file activation.
func RotateEncryptionKeyData(db *dbstore.Store, oldKey, newKey []byte, now time.Time) error {
	if db == nil || len(oldKey) != 32 || len(newKey) != 32 {
		return errors.New("security: invalid encryption key rotation input")
	}
	until := now.UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	updatedAt := now.UTC().Format(time.RFC3339Nano)
	ctx, cancel := context.WithTimeout(context.Background(), reportReencryptionTimeout)
	err := db.Write(ctx, func(tx *sql.Tx) error {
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
		return nil
	})
	cancel()
	if err != nil {
		return err
	}
	for _, column := range []struct {
		table, name, purpose string
		base64Encoded        bool
	}{
		{table: "security_reports", name: "body_enc", purpose: "security-reports"},
		{table: "security_reports", name: "contact_enc", purpose: "security-report-contact"},
		{table: "api_tokens", name: "token_enc", purpose: "api_tokens", base64Encoded: true},
	} {
		idColumn := "id"
		if column.table == "security_reports" {
			idColumn = "tracking_id"
		}
		if err := reencryptColumnInBatches(db, column.table, idColumn, column.name, column.purpose, column.base64Encoded, oldKey, newKey); err != nil {
			return err
		}
	}
	return nil
}

const encryptionRotationBatchSize = 500

type encryptionRotationRow struct {
	id         string
	ciphertext []byte
}

func reencryptColumnInBatches(db *dbstore.Store, table, idColumn, column, purpose string, base64Encoded bool, oldKey, newKey []byte) error {
	lastID := ""
	for {
		ctx, cancel := context.WithTimeout(context.Background(), reportReencryptionTimeout)
		count := 0
		nextID := lastID
		err := db.Write(ctx, func(tx *sql.Tx) error {
			query := fmt.Sprintf(`SELECT %s, %s FROM %s WHERE %s > ?`, idColumn, column, table, idColumn)
			if table == "security_reports" && column == "body_enc" {
				query += " AND body_alg = 'aes-256-gcm'"
			}
			if table == "security_reports" && column == "contact_enc" {
				query += " AND contact_enc IS NOT NULL"
			}
			query += fmt.Sprintf(" ORDER BY %s LIMIT 500", idColumn)
			rows, err := tx.QueryContext(ctx, query, lastID)
			if err != nil {
				return fmt.Errorf("security: read %s for key rotation: %w", column, err)
			}
			batch := make([]encryptionRotationRow, 0, encryptionRotationBatchSize)
			for rows.Next() {
				var row encryptionRotationRow
				if err := rows.Scan(&row.id, &row.ciphertext); err != nil {
					_ = rows.Close()
					return fmt.Errorf("security: scan %s for key rotation: %w", column, err)
				}
				batch = append(batch, row)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("security: iterate %s for key rotation: %w", column, err)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("security: close %s for key rotation: %w", column, err)
			}
			for _, row := range batch {
				ciphertext := row.ciphertext
				if base64Encoded {
					ciphertext, err = base64.StdEncoding.DecodeString(string(ciphertext))
					if err != nil {
						return fmt.Errorf("security: decode %s %s during key rotation: %w", table, row.id, err)
					}
				}
				plain, decryptErr := DecryptWithSecret(oldKey, ciphertext, purpose)
				if decryptErr != nil {
					if _, nextErr := DecryptWithSecret(newKey, ciphertext, purpose); nextErr != nil {
						return fmt.Errorf("security: decrypt %s %s during key rotation: %w", table, row.id, nextErr)
					}
					continue
				}
				reencrypted, err := EncryptWithSecret(newKey, plain, purpose)
				if err != nil {
					return fmt.Errorf("security: encrypt %s %s during key rotation: %w", table, row.id, err)
				}
				var stored any = reencrypted
				if base64Encoded {
					stored = base64.StdEncoding.EncodeToString(reencrypted)
				}
				if _, err := tx.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", table, column, idColumn), stored, row.id); err != nil {
					return fmt.Errorf("security: update %s %s during key rotation: %w", table, row.id, err)
				}
			}
			count = len(batch)
			if count > 0 {
				nextID = batch[count-1].id
			}
			return nil
		})
		cancel()
		if err != nil {
			return err
		}
		lastID = nextID
		if count < encryptionRotationBatchSize {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	return updateSecurityReport(db, trackingID, status, comment, disclosureDate, now, cveID...)
}

func updateSecurityReport(db *dbstore.Store, trackingID string, status, comment *string, disclosureDate *time.Time, now time.Time, cveID ...*string) (string, string, error) {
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
		oldStatus, newStatus, err = updateSecurityReportTx(ctx, tx, trackingID, status, comment, disclosureDate, cve, severity, now)
		return err
	})
	if err != nil {
		return oldStatus, oldStatus, err
	}
	return oldStatus, newStatus, nil
}

func updateSecurityReportTx(ctx context.Context, tx *sql.Tx, trackingID string, status, comment *string, disclosureDate *time.Time, cveID, severity *string, now time.Time) (string, string, error) {
	var oldStatus, oldComment, oldSeverity string
	var oldCVE sql.NullString
	var oldDisclosure sql.NullString
	var closedValue any
	if err := tx.QueryRowContext(ctx, `SELECT status, COALESCE(researcher_comment, ''), strftime('%Y-%m-%d', disclosure_date), closed_at, cve_id, severity FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&oldStatus, &oldComment, &oldDisclosure, &closedValue, &oldCVE, &oldSeverity); err != nil {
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
	closedAt := closedValue
	if newStatus == "disclosed" || newStatus == "wont_fix" {
		if closedAt == nil {
			closedAt = now.UTC()
		}
	}
	updatedAt := now.UTC()
	result, err := tx.ExecContext(ctx, `UPDATE security_reports SET status = ?, researcher_comment = ?, disclosure_date = ?, closed_at = ?, cve_id = ?, severity = ?, updated_at = ?
		WHERE tracking_id = ? AND status = ? AND COALESCE(researcher_comment, '') = ?
		AND COALESCE(strftime('%Y-%m-%d', disclosure_date), '') = ?
		AND ((closed_at = ?) OR (closed_at IS NULL AND ? IS NULL))
		AND COALESCE(cve_id, '') = ? AND severity = ?`,
		newStatus, newComment, disclosure, closedAt, newCVE, newSeverity, updatedAt, trackingID,
		oldStatus, oldComment, oldDisclosure.String, closedValue, closedValue, oldCVE.String, oldSeverity)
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
		if err := insertSecurityThanksTx(ctx, tx, trackingID, now); err != nil {
			return oldStatus, oldStatus, err
		}
	}
	return oldStatus, newStatus, nil
}

func insertSecurityThanksTx(ctx context.Context, tx *sql.Tx, trackingID string, now time.Time) error {
	var preference, severity string
	var creditName sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT credit_pref, credit_name, severity FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&preference, &creditName, &severity); err != nil {
		return fmt.Errorf("security: load disclosed report credit: %w", err)
	}
	if creditName.Valid && creditName.String == "" {
		creditName.Valid = false
	}
	if preference == "no" {
		return nil
	}
	credit := ""
	switch preference {
	case "name", "handle":
		if !creditName.Valid || creditName.String == "" {
			return errors.New("security: disclosed researcher credit is unavailable")
		}
		credit = creditName.String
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
	var closed sql.NullTime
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
	if closed.Valid && now.UTC().After(closed.Time.UTC().Add(30*24*time.Hour)) {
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
		t := closed.Time.UTC()
		status.ClosedAt = &t
	}
	return status, nil
}

func consumeSecurityAccessTokenTx(ctx context.Context, tx *sql.Tx, trackingID, token string, now time.Time, status *SecurityReportStatus) error {
	var hash string
	var lastAccessDay sql.NullString
	var disclosure sql.NullString
	var closed sql.NullTime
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
	if closed.Valid && now.UTC().After(closed.Time.UTC().Add(30*24*time.Hour)) {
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
		t := closed.Time.UTC()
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
