package pgp

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/security"
)

const (
	stagedPublicKeyFile  = "pgp.pub.asc.new"
	stagedPrivateKeyFile = "pgp.priv.asc.enc.new"
)

// ErrRotationInProgress means the database commit marker and active public-key
// file differ while a rotation is being finalized.
var ErrRotationInProgress = errors.New("pgp: key rotation is being finalized")

// RotationMetadata is the single active PGP key metadata row.
type RotationMetadata struct {
	Fingerprint   string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	LastRotatedAt *time.Time
	Revoked       bool
}

// ParsePublic parses a single armored public key.
func ParsePublic(armoredText string) (*openpgp.Entity, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader([]byte(armoredText)))
	if err != nil {
		return nil, fmt.Errorf("pgp: parse public key: %w", err)
	}
	if len(entities) != 1 {
		return nil, fmt.Errorf("pgp: public key ring contains %d entities, want 1", len(entities))
	}
	return entities[0], nil
}

// PublicKeyTimes returns the creation and expiry times encoded by a public key.
func PublicKeyTimes(entity *openpgp.Entity) (time.Time, time.Time, error) {
	if entity == nil || entity.PrimaryKey == nil {
		return time.Time{}, time.Time{}, errors.New("pgp: public key has no primary key")
	}
	created := entity.PrimaryKey.CreationTime.UTC()
	selfSignature, _ := entity.PrimarySelfSignature()
	if selfSignature == nil || selfSignature.KeyLifetimeSecs == nil || *selfSignature.KeyLifetimeSecs == 0 {
		return created, time.Time{}, nil
	}
	return created, created.Add(time.Duration(*selfSignature.KeyLifetimeSecs) * time.Second), nil
}

// StageRotation writes both replacement key files before the database commit.
func StageRotation(configDir string, keypair *Keypair, installationSecret []byte) error {
	if keypair == nil || len(installationSecret) != 32 {
		return errors.New("pgp: invalid staged keypair")
	}
	securityDir, err := SecurityDir(configDir)
	if err != nil {
		return err
	}
	sealed, err := security.EncryptWithSecret(installationSecret, []byte(keypair.PrivateArmor), privateKeyKDFInfo)
	if err != nil {
		return fmt.Errorf("pgp: encrypt staged private key: %w", err)
	}
	if err := writeKeyFileAtomic(securityDir, filepath.Join(securityDir, stagedPublicKeyFile), []byte(keypair.PublicArmor), 0o644); err != nil {
		return fmt.Errorf("pgp: stage public key: %w", err)
	}
	if err := writeKeyFileAtomic(securityDir, filepath.Join(securityDir, stagedPrivateKeyFile), sealed, 0o600); err != nil {
		return fmt.Errorf("pgp: stage private key: %w", err)
	}
	return nil
}

// RemoveStagedRotation removes replacement files that have not been committed.
func RemoveStagedRotation(configDir string) error {
	securityDir := filepath.Join(configDir, SecurityDirName)
	return removeStagedRotationFiles(filepath.Join(securityDir, stagedPublicKeyFile), filepath.Join(securityDir, stagedPrivateKeyFile))
}

// CommitRotation atomically re-encrypts every PGP report and records the new
// active fingerprint used to finish staged-file activation after a crash.
func CommitRotation(ctx context.Context, store *dbstore.Store, keypair *Keypair, oldFingerprint string, oldPrivate *openpgp.Entity, now time.Time) error {
	if store == nil || keypair == nil || !validFingerprint(keypair.Fingerprint) || now.IsZero() {
		return errors.New("pgp: invalid rotation commit input")
	}
	return store.WriteWithTimeout(ctx, 5*time.Minute, func(tx *sql.Tx) error {
		if oldFingerprint != "" {
			if oldPrivate == nil || Fingerprint(oldPrivate) != oldFingerprint {
				return errors.New("pgp: previous private key does not match rotation fingerprint")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET fingerprint = fingerprint WHERE id = 1 AND fingerprint = ?`, oldFingerprint); err != nil {
				return fmt.Errorf("pgp: lock active metadata for rotation: %w", err)
			}
			var activeFingerprint string
			if err := tx.QueryRowContext(ctx, `SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1`).Scan(&activeFingerprint); err == nil {
				if activeFingerprint != oldFingerprint {
					return errors.New("pgp: active metadata changed before rotation commit")
				}
			} else if !errors.Is(err, sql.ErrNoRows) || len(oldFingerprint) != 64 {
				return fmt.Errorf("pgp: active metadata changed before rotation commit")
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc FROM security_reports WHERE body_alg = 'pgp'`)
		if err != nil {
			return fmt.Errorf("pgp: read reports for rotation: %w", err)
		}
		type reportBody struct {
			trackingID string
			ciphertext []byte
		}
		var reports []reportBody
		for rows.Next() {
			var report reportBody
			if err := rows.Scan(&report.trackingID, &report.ciphertext); err != nil {
				_ = rows.Close()
				return fmt.Errorf("pgp: scan report for rotation: %w", err)
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("pgp: iterate reports for rotation: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("pgp: close reports for rotation: %w", err)
		}
		if len(reports) > 0 && oldPrivate == nil {
			return errors.New("pgp: previous private key is required to re-encrypt stored reports")
		}
		for _, report := range reports {
			ciphertext, err := ReencryptMessage(report.ciphertext, oldPrivate, keypair.PublicArmor)
			if err != nil {
				return fmt.Errorf("pgp: re-encrypt stored report %s: %w", report.trackingID, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ? WHERE tracking_id = ?`, ciphertext, report.trackingID); err != nil {
				return fmt.Errorf("pgp: update stored report %s: %w", report.trackingID, err)
			}
		}

		rotatedAt := now.UTC()
		if oldFingerprint != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE pgp_keypairs SET last_rotated_at = ? WHERE UPPER(fingerprint) = UPPER(?)`, rotatedAt.Unix(), oldFingerprint); err != nil {
				return fmt.Errorf("pgp: mark previous key rotated: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pgp_keypairs (fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (?, ?, ?, ?, '[]', 0)`, keypair.Fingerprint, keypair.CreatedAt.Unix(), keypair.ExpiresAt.Unix(), rotatedAt.Unix()); err != nil {
			return fmt.Errorf("pgp: insert rotated key history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM security_pgp_key_metadata WHERE id = 1`); err != nil {
			return fmt.Errorf("pgp: replace active key metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (1, ?, ?, ?, ?, '[]', FALSE)`, keypair.Fingerprint, keypair.CreatedAt.UTC(), keypair.ExpiresAt.UTC(), rotatedAt); err != nil {
			return fmt.Errorf("pgp: store active key metadata: %w", err)
		}
		return nil
	})
}

// EncryptAndStoreSecurityReport serializes report insertion against key
// rotation and encrypts only after confirming the active file matches metadata.
func EncryptAndStoreSecurityReport(ctx context.Context, store *dbstore.Store, publicKeyPath string, plaintext []byte, report security.SecurityReportMetadata) ([]byte, error) {
	if store == nil || publicKeyPath == "" || len(plaintext) == 0 {
		return nil, errors.New("pgp: invalid report encryption request")
	}
	publicData, err := readRegularIfPresent(publicKeyPath)
	if err != nil || len(publicData) == 0 {
		return nil, errors.New("pgp: active public key is unavailable")
	}
	fileFingerprint, err := FingerprintPublic(string(publicData))
	if err != nil {
		return nil, err
	}
	var ciphertext []byte
	err = store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET fingerprint = fingerprint WHERE id = 1 AND revoked = FALSE`); err != nil {
			return fmt.Errorf("pgp: lock active metadata for report: %w", err)
		}
		var fingerprint string
		var revoked bool
		if err := tx.QueryRowContext(ctx, `SELECT fingerprint, revoked FROM security_pgp_key_metadata WHERE id = 1`).Scan(&fingerprint, &revoked); err != nil {
			return fmt.Errorf("pgp: read active metadata for report: %w", err)
		}
		if revoked {
			return errors.New("pgp: active key is revoked")
		}
		if fileFingerprint != fingerprint {
			return ErrRotationInProgress
		}
		encrypted, err := EncryptFor(string(publicData), plaintext)
		if err != nil {
			return fmt.Errorf("pgp: encrypt security report: %w", err)
		}
		report.Ciphertext = encrypted
		report.Encryption = "pgp"
		if err := security.StoreSecurityReportTx(ctx, tx, report); err != nil {
			return err
		}
		ciphertext = encrypted
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ciphertext, nil
}

// RecoverRotation finishes a committed rotation or removes files from a
// rotation whose metadata transaction did not commit.
func RecoverRotation(store *dbstore.Store, configDir string, installationSecret []byte) (bool, error) {
	if store == nil || len(installationSecret) != 32 {
		return false, errors.New("pgp: invalid rotation recovery input")
	}
	securityDir := filepath.Join(configDir, SecurityDirName)
	stagedPublicPath := filepath.Join(securityDir, stagedPublicKeyFile)
	stagedPrivatePath := filepath.Join(securityDir, stagedPrivateKeyFile)
	stagedPublic, publicErr := readRegularIfPresent(stagedPublicPath)
	stagedPrivate, privateErr := readRegularIfPresent(stagedPrivatePath)
	if publicErr != nil || privateErr != nil {
		return false, errors.Join(publicErr, privateErr)
	}
	if len(stagedPublic) == 0 && len(stagedPrivate) == 0 {
		return false, nil
	}
	metadata, found, err := ReadRotationMetadata(store)
	if err != nil {
		return false, err
	}
	if !found {
		return false, removeStagedRotationFiles(stagedPublicPath, stagedPrivatePath)
	}
	candidateFingerprint := ""
	if len(stagedPublic) > 0 {
		candidateFingerprint, err = FingerprintPublic(string(stagedPublic))
		if err != nil {
			return false, fmt.Errorf("pgp: inspect staged public key: %w", err)
		}
	} else {
		activePublic, activeErr := readRegularIfPresent(filepath.Join(securityDir, publicKeyFile))
		if activeErr != nil {
			return false, activeErr
		}
		if len(activePublic) > 0 {
			candidateFingerprint, err = FingerprintPublic(string(activePublic))
			if err != nil {
				return false, err
			}
		}
	}
	if candidateFingerprint != metadata.Fingerprint {
		if len(stagedPublic) == 0 {
			return false, errors.New("pgp: committed rotation marker does not match active or staged public key")
		}
		return false, removeStagedRotationFiles(stagedPublicPath, stagedPrivatePath)
	}
	if len(stagedPrivate) > 0 {
		plain, err := security.DecryptWithSecret(installationSecret, stagedPrivate, privateKeyKDFInfo)
		if err != nil {
			return false, fmt.Errorf("pgp: decrypt committed staged private key: %w", err)
		}
		entity, err := ParsePrivate(string(plain))
		if err != nil {
			return false, fmt.Errorf("pgp: parse committed staged private key: %w", err)
		}
		if Fingerprint(entity) != metadata.Fingerprint {
			return false, errors.New("pgp: committed staged private key does not match metadata")
		}
	}
	if err := finalizeRotationFiles(configDir, metadata, installationSecret); err != nil {
		return false, fmt.Errorf("pgp: finish committed key rotation: %w", err)
	}
	return true, nil
}

// ReadRotationMetadata returns the active key's commit-marker metadata.
func ReadRotationMetadata(store *dbstore.Store) (RotationMetadata, bool, error) {
	var metadata RotationMetadata
	var lastRotated sql.NullTime
	err := store.QueryRow(`SELECT fingerprint, created_at, expires_at, last_rotated_at, revoked FROM security_pgp_key_metadata WHERE id = 1`).Scan(&metadata.Fingerprint, &metadata.CreatedAt, &metadata.ExpiresAt, &lastRotated, &metadata.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return RotationMetadata{}, false, nil
	}
	if err != nil {
		return RotationMetadata{}, false, fmt.Errorf("pgp: read active key metadata: %w", err)
	}
	if lastRotated.Valid {
		rotated := lastRotated.Time.UTC()
		metadata.LastRotatedAt = &rotated
	}
	return metadata, true, nil
}

// AdoptPublicKeyMetadata records an existing active key if its metadata row is
// missing, preserving the key's self-signed creation and expiry values.
func AdoptPublicKeyMetadata(store *dbstore.Store, configDir string) error {
	if _, found, err := ReadRotationMetadata(store); err != nil || found {
		return err
	}
	publicArmor, err := LoadPublic(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pgp: read public key for metadata adoption: %w", err)
	}
	entity, err := ParsePublic(publicArmor)
	if err != nil {
		return err
	}
	// Previous releases generated v6 keys whose 64-character fingerprint
	// cannot fit the canonical v4 metadata column; startup rotates them first.
	if len(Fingerprint(entity)) == 64 {
		return nil
	}
	createdAt, expiresAt, err := PublicKeyTimes(entity)
	if err != nil {
		return err
	}
	if expiresAt.IsZero() {
		return errors.New("pgp: active public key has no expiry")
	}
	if record, recordErr := ActiveRecord(store); recordErr != nil {
		return recordErr
	} else if record != nil && record.Fingerprint == Fingerprint(entity) {
		createdAt, expiresAt = record.CreatedAt, record.ExpiresAt
	}
	_, err = store.Exec(`INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (1, ?, ?, ?, NULL, '[]', FALSE)`, Fingerprint(entity), createdAt.UTC(), expiresAt.UTC())
	if err != nil {
		return fmt.Errorf("pgp: adopt active key metadata: %w", err)
	}
	return nil
}

func finalizeRotationFiles(configDir string, metadata RotationMetadata, installationSecret []byte) error {
	dir := filepath.Join(configDir, SecurityDirName)
	stagedPublicPath := filepath.Join(dir, stagedPublicKeyFile)
	stagedPrivatePath := filepath.Join(dir, stagedPrivateKeyFile)
	activePublicPath := filepath.Join(dir, publicKeyFile)
	activePrivatePath := filepath.Join(dir, privateKeyFile)

	activePublic, err := readRegularIfPresent(activePublicPath)
	if err != nil {
		return err
	}
	activeFingerprint := ""
	if len(activePublic) > 0 {
		activeFingerprint, err = FingerprintPublic(string(activePublic))
		if err != nil {
			return err
		}
	}
	activePrivate, err := readRegularIfPresent(activePrivatePath)
	if err != nil {
		return err
	}
	activePrivateFingerprint := ""
	if len(activePrivate) > 0 {
		plain, decryptErr := security.DecryptWithSecret(installationSecret, activePrivate, privateKeyKDFInfo)
		if decryptErr != nil {
			return errors.New("pgp: active private key is unreadable during rotation recovery")
		}
		entity, parseErr := ParsePrivate(string(plain))
		if parseErr != nil {
			return fmt.Errorf("pgp: parse active private key during recovery: %w", parseErr)
		}
		activePrivateFingerprint = Fingerprint(entity)
	}

	if activePrivateFingerprint != metadata.Fingerprint && activeFingerprint != metadata.Fingerprint && (activePrivateFingerprint != "" || activeFingerprint != "") {
		if activeFingerprint == "" || activePrivateFingerprint == "" || activeFingerprint != activePrivateFingerprint {
			return errors.New("pgp: active keypair is incomplete before staged rotation")
		}
		rotatedAt := time.Now().UTC()
		if metadata.LastRotatedAt != nil {
			rotatedAt = *metadata.LastRotatedAt
		}
		if err := ArchiveCurrentKeypair(configDir, activeFingerprint, rotatedAt.Add(RotationGrace)); err != nil {
			return err
		}
		retiredPath := filepath.Join(dir, retiredPrivateKeyFile)
		if err := os.Chtimes(retiredPath, rotatedAt, rotatedAt); err != nil {
			return fmt.Errorf("pgp: timestamp retired private key: %w", err)
		}
	}
	if activeFingerprint == metadata.Fingerprint && activePrivateFingerprint != "" && activePrivateFingerprint != metadata.Fingerprint {
		return errors.New("pgp: active public and private keys are inconsistent during rotation recovery")
	}

	if stagedPrivate, err := readRegularIfPresent(stagedPrivatePath); err != nil {
		return err
	} else if len(stagedPrivate) > 0 {
		if err := os.Rename(stagedPrivatePath, activePrivatePath); err != nil {
			return fmt.Errorf("pgp: activate staged private key: %w", err)
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
	} else if activePrivateFingerprint != metadata.Fingerprint {
		return errors.New("pgp: committed staged private key is missing")
	}
	if stagedPublic, err := readRegularIfPresent(stagedPublicPath); err != nil {
		return err
	} else if len(stagedPublic) > 0 {
		if err := os.Rename(stagedPublicPath, activePublicPath); err != nil {
			return fmt.Errorf("pgp: activate staged public key: %w", err)
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
	} else if activeFingerprint != metadata.Fingerprint {
		return errors.New("pgp: committed staged public key is missing")
	}
	return nil
}

func readRegularIfPresent(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("pgp: rotation path is not a regular file")
	}
	return os.ReadFile(path)
}

func removeStagedRotationFiles(paths ...string) error {
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func writeKeyFileAtomic(dir, path string, data []byte, mode os.FileMode) error {
	temp, err := os.CreateTemp(dir, ".pgp-stage-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if err := temp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return err
	}
	return nil
}
