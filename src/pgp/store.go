package pgp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/security"
)

// Query timeouts per the AI.md PART 10 table: simple SELECTs get 5 seconds,
// writes get 10 seconds.
const (
	storeReadTimeout  = 5 * time.Second
	storeWriteTimeout = 10 * time.Second
)

// SecurityDirName is the subdirectory of {config_dir} holding the keypair
// and keyserver publish state.
const SecurityDirName = "security"

const (
	publicKeyFile         = "pgp.pub.asc"
	privateKeyFile        = "pgp.priv.asc.enc"
	retiredPrivateKeyFile = "pgp.priv.old.asc.enc"
	keyserversFile        = "keyservers.state"
	privateKeyKDFInfo     = "ipgaze:pgp-private-key:v1"
)

// SecurityDir returns {config_dir}/security, creating it (mode 0700) if needed.
func SecurityDir(configDir string) (string, error) {
	dir := filepath.Join(configDir, SecurityDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("pgp: create security dir: %w", err)
	}
	return dir, nil
}

// SaveKeypair writes the public key (plaintext) and private key (AES-256-GCM
// encrypted with a key derived from installationSecret) to disk.
func SaveKeypair(configDir string, kp *Keypair, installationSecret []byte) error {
	dir, err := SecurityDir(configDir)
	if err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(dir, publicKeyFile), []byte(kp.PublicArmor), 0o644); err != nil {
		return fmt.Errorf("pgp: write public key: %w", err)
	}

	sealed, err := security.EncryptWithSecret(installationSecret, []byte(kp.PrivateArmor), privateKeyKDFInfo)
	if err != nil {
		return fmt.Errorf("pgp: encrypt private key: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, privateKeyFile), sealed, 0o600); err != nil {
		return fmt.Errorf("pgp: write private key: %w", err)
	}

	return nil
}

// LoadPublic returns the ASCII-armored public key, or ("", os.ErrNotExist)
// if no keypair has been generated.
func LoadPublic(configDir string) (string, error) {
	return LoadPublicFile(filepath.Join(configDir, SecurityDirName, publicKeyFile))
}

func LoadPublicFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// LoadPrivateArmor decrypts and returns the ASCII-armored private key.
func LoadPrivateArmor(configDir string, installationSecret []byte) (string, error) {
	return LoadPrivateArmorFile(filepath.Join(configDir, SecurityDirName, privateKeyFile), installationSecret)
}

func LoadPrivateArmorFile(path string, installationSecret []byte) (string, error) {
	sealed, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	plain, err := security.DecryptWithSecret(installationSecret, sealed, privateKeyKDFInfo)
	if err != nil {
		return "", fmt.Errorf("pgp: decrypt private key: %w", err)
	}
	return string(plain), nil
}

// ArchiveCurrentKeypair preserves the encrypted active key files until the
// supplied expiry so reports encrypted to the previous public key remain
// decryptable during PGP rotation grace.
func ArchiveCurrentKeypair(configDir, fingerprint string, expiresAt time.Time) error {
	if !validFingerprint(fingerprint) || expiresAt.IsZero() {
		return errors.New("pgp: invalid key archive metadata")
	}
	dir, err := SecurityDir(configDir)
	if err != nil {
		return err
	}
	if err := PruneArchivedKeypairs(configDir, time.Now()); err != nil {
		return err
	}
	expires := expiresAt.UTC().Unix()
	archiveDir := filepath.Join(dir, "archive")
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return fmt.Errorf("pgp: create key archive: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("pgp: sync key archive directory: %w", err)
	}
	for _, name := range []string{publicKeyFile, privateKeyFile} {
		data, err := readRegularIfPresent(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("pgp: read active key for archive: %w", err)
		}
		if len(data) == 0 {
			return errors.New("pgp: active key is missing during archive")
		}
		extension := strings.TrimPrefix(name, "pgp")
		archivePath := filepath.Join(archiveDir, fingerprint+"."+strconv.FormatInt(expires, 10)+extension)
		mode := os.FileMode(0o644)
		if name == privateKeyFile {
			mode = 0o600
		}
		if err := writeKeyFileAtomic(archiveDir, archivePath, data, mode); err != nil {
			return fmt.Errorf("pgp: archive active key: %w", err)
		}
		if name == privateKeyFile {
			retiredPath := filepath.Join(dir, retiredPrivateKeyFile)
			if err := writeKeyFileAtomic(dir, retiredPath, data, 0o600); err != nil {
				return fmt.Errorf("pgp: retain previous private key: %w", err)
			}
			if err := os.Chmod(retiredPath, 0o600); err != nil {
				return fmt.Errorf("pgp: secure previous private key: %w", err)
			}
		}
	}
	return nil
}

// LoadArchivedPrivateArmor decrypts a retained previous key by fingerprint.
func LoadArchivedPrivateArmor(configDir, fingerprint string, installationSecret []byte) (string, error) {
	if !validFingerprint(fingerprint) {
		return "", errors.New("pgp: invalid archived key fingerprint")
	}
	dir := filepath.Join(configDir, SecurityDirName, "archive")
	paths, err := filepath.Glob(filepath.Join(dir, fingerprint+".*.priv.asc.enc"))
	if err != nil {
		return "", fmt.Errorf("pgp: find archived private key: %w", err)
	}
	if len(paths) == 0 {
		return "", os.ErrNotExist
	}
	sealed, err := os.ReadFile(paths[0])
	if err != nil {
		return "", err
	}
	plain, err := security.DecryptWithSecret(installationSecret, sealed, privateKeyKDFInfo)
	if err != nil {
		return "", fmt.Errorf("pgp: decrypt archived private key: %w", err)
	}
	return string(plain), nil
}

func validFingerprint(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

// PruneArchivedKeypairs removes retired private/public keys after their
// in-flight report grace period has expired.
func PruneArchivedKeypairs(configDir string, now time.Time) error {
	dir := filepath.Join(configDir, SecurityDirName, "archive")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pgp: read key archive: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		parts := strings.Split(name, ".")
		if len(parts) < 4 || !strings.Contains(name, ".priv.asc.enc") {
			continue
		}
		expiresIndex := len(parts) - 4
		expires, err := strconv.ParseInt(parts[expiresIndex], 10, 64)
		if err != nil || now.Unix() <= expires {
			continue
		}
		fingerprint := strings.Join(parts[:expiresIndex], ".")
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("pgp: remove expired archived key: %w", err)
		}
		publicPath := filepath.Join(dir, fingerprint+"."+parts[expiresIndex]+".pub.asc")
		if err := os.Remove(publicPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("pgp: remove expired archived public key: %w", err)
		}
	}
	return nil
}

// ReencryptPrivateKey decrypts active, retired, and archived on-disk private
// keys with oldSecret and re-writes them encrypted with newSecret, leaving the
// public key and DB records untouched. Used by `--maintenance secret rotate
// installation_secret` (AI.md PART 11 "Secret Rotation"). A no-op if no keys
// exist on disk yet.
func ReencryptPrivateKey(configDir string, oldSecret, newSecret []byte) error {
	dir := filepath.Join(configDir, SecurityDirName)
	if Exists(configDir) {
		securityDir, err := SecurityDir(configDir)
		if err != nil {
			return err
		}
		if err := reencryptPrivateKeyFile(filepath.Join(securityDir, privateKeyFile), oldSecret, newSecret); err != nil {
			return fmt.Errorf("pgp: re-encrypt private key: %w", err)
		}
	}
	if err := reencryptPrivateKeyFileIfPresent(filepath.Join(dir, retiredPrivateKeyFile), oldSecret, newSecret); err != nil {
		return fmt.Errorf("pgp: re-encrypt retired private key: %w", err)
	}
	return ReencryptArchivedPrivateKeys(configDir, oldSecret, newSecret)
}

func reencryptPrivateKeyFileIfPresent(path string, oldSecret, newSecret []byte) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return reencryptPrivateKeyFile(path, oldSecret, newSecret)
}

func reencryptPrivateKeyFile(path string, oldSecret, newSecret []byte) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("private key path is not a regular file")
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := security.DecryptWithSecret(newSecret, sealed, privateKeyKDFInfo); err == nil {
		return nil
	}
	plain, err := security.DecryptWithSecret(oldSecret, sealed, privateKeyKDFInfo)
	if err != nil {
		return errors.New("private key is unreadable with current and previous installation secrets")
	}
	resealed, err := security.EncryptWithSecret(newSecret, plain, privateKeyKDFInfo)
	if err != nil {
		return fmt.Errorf("encrypt private key: %w", err)
	}
	return writePrivateKeyAtomic(filepath.Dir(path), path, resealed)
}

func writePrivateKeyAtomic(dir, path string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".pgp-rotation-*.tmp")
	if err != nil {
		return fmt.Errorf("create private-key temp file: %w", err)
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("secure private-key temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write private-key temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync private-key temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close private-key temp file: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("replace private-key file: %w", err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open private-key directory for sync: %w", err)
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return fmt.Errorf("sync private-key directory: %w", err)
	}
	return nil
}

// ReencryptArchivedPrivateKeys preserves the report-key grace archive when
// the installation secret used to protect each private key is rotated.
func ReencryptArchivedPrivateKeys(configDir string, oldSecret, newSecret []byte) error {
	dir := filepath.Join(configDir, SecurityDirName, "archive")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pgp: read archived keys for re-encryption: %w", err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".priv.asc.enc") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := reencryptPrivateKeyFile(path, oldSecret, newSecret); err != nil {
			return fmt.Errorf("pgp: re-encrypt archived private key: %w", err)
		}
	}
	return nil
}

// Exists reports whether a keypair is currently on disk.
func Exists(configDir string) bool {
	_, err := os.Stat(filepath.Join(configDir, SecurityDirName, publicKeyFile))
	return err == nil
}

// DeleteKeypair removes active and retired key files from disk. Missing files are not an error.
func DeleteKeypair(configDir string) error {
	dir := filepath.Join(configDir, SecurityDirName)
	for _, name := range []string{publicKeyFile, privateKeyFile, retiredPrivateKeyFile} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("pgp: delete %s: %w", name, err)
		}
	}
	if err := os.RemoveAll(filepath.Join(dir, "archive")); err != nil {
		return fmt.Errorf("pgp: delete archived keys: %w", err)
	}
	return nil
}

// -----------------------------------------------------------------------
// DB metadata (pgp_keypairs table) — AI.md PART 11 "Keypair properties
// stored in DB". The keys themselves never touch this table.
// -----------------------------------------------------------------------

// Record mirrors a row of the pgp_keypairs table.
type Record struct {
	ID                  int64
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished map[string]int64
	Revoked             bool
}

// InsertRecord records a newly generated/rotated keypair's metadata.
func InsertRecord(db *dbstore.Store, fingerprint string, createdAt, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), storeWriteTimeout)
	defer cancel()
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO pgp_keypairs (fingerprint, created_at, expires_at, keyservers_published, revoked)
			 VALUES (?, ?, ?, '{}', 0)`, fingerprint, createdAt.Unix(), expiresAt.Unix()); err != nil {
			return fmt.Errorf("pgp: insert keypair history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM security_pgp_key_metadata WHERE id = 1`); err != nil {
			return fmt.Errorf("pgp: replace active key metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (1, ?, ?, ?, NULL, '[]', FALSE)`, fingerprint, createdAt.UTC(), expiresAt.UTC()); err != nil {
			return fmt.Errorf("pgp: insert active key metadata: %w", err)
		}
		return nil
	})
}

// MarkRotated stamps last_rotated_at on the active (non-revoked) keypair row
// that preceded the rotation, identified by fingerprint.
func MarkRotated(db *dbstore.Store, fingerprint string) error {
	ctx, cancel := context.WithTimeout(context.Background(), storeWriteTimeout)
	defer cancel()
	rotatedAt := time.Now().UTC()
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE pgp_keypairs SET last_rotated_at = ? WHERE fingerprint = ?`, rotatedAt.Unix(), fingerprint); err != nil {
			return fmt.Errorf("pgp: mark rotated: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET last_rotated_at = ? WHERE id = 1 AND fingerprint = ?`, rotatedAt, fingerprint); err != nil {
			return fmt.Errorf("pgp: mark active key metadata rotated: %w", err)
		}
		return nil
	})
}

// MarkRevoked sets revoked = 1 on the given fingerprint's row (AI.md PART 11
// "Delete" — the key file may be gone but the fingerprint stays in audit history).
func MarkRevoked(db *dbstore.Store, fingerprint string) error {
	ctx, cancel := context.WithTimeout(context.Background(), storeWriteTimeout)
	defer cancel()
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE pgp_keypairs SET revoked = 1 WHERE fingerprint = ?`, fingerprint); err != nil {
			return fmt.Errorf("pgp: mark revoked: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET revoked = TRUE WHERE id = 1 AND fingerprint = ?`, fingerprint); err != nil {
			return fmt.Errorf("pgp: revoke active key metadata: %w", err)
		}
		return nil
	})
}

// ActiveRecord returns the most recent non-revoked keypair record, or
// (nil, nil) if none exists.
func ActiveRecord(db *dbstore.Store) (*Record, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeReadTimeout)
	defer cancel()
	var (
		fingerprint string
		createdAt   time.Time
		expiresAt   sql.NullTime
		lastRotated sql.NullTime
		published   string
		revoked     bool
	)
	err := db.QueryRowContext(ctx, `SELECT fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked FROM security_pgp_key_metadata WHERE id = 1`).Scan(&fingerprint, &createdAt, &expiresAt, &lastRotated, &published, &revoked)
	if errors.Is(err, sql.ErrNoRows) || err == nil && revoked {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pgp: read active key metadata: %w", err)
	}
	var keyservers map[string]int64
	if err := json.Unmarshal([]byte(published), &keyservers); err != nil {
		var hosts []struct {
			Host      string `json:"host"`
			Published int64  `json:"published_at"`
		}
		if listErr := json.Unmarshal([]byte(published), &hosts); listErr != nil {
			return nil, fmt.Errorf("pgp: parse active keyserver metadata: %w", err)
		}
		keyservers = make(map[string]int64, len(hosts))
		for _, host := range hosts {
			if host.Host != "" && host.Published > 0 {
				keyservers[host.Host] = host.Published
			}
		}
	}
	if keyservers == nil {
		keyservers = map[string]int64{}
	}
	record := &Record{ID: 1, Fingerprint: fingerprint, CreatedAt: createdAt.UTC(), KeyserversPublished: keyservers}
	if expiresAt.Valid {
		record.ExpiresAt = expiresAt.Time.UTC()
	}
	if lastRotated.Valid {
		rotated := lastRotated.Time.UTC()
		record.LastRotatedAt = &rotated
	}
	return record, nil
}

// RecordKeyserverPublish updates keyservers_published for fingerprint with
// the given host and publish timestamp.
func RecordKeyserverPublish(db *dbstore.Store, fingerprint, host string, publishedAt time.Time) error {
	return RecordKeyserverPublishContext(context.Background(), db, fingerprint, host, publishedAt)
}

// RecordKeyserverPublishContext persists a successful publish under ctx.
func RecordKeyserverPublishContext(ctx context.Context, db *dbstore.Store, fingerprint, host string, publishedAt time.Time) error {
	readCtx, cancelRead := context.WithTimeout(ctx, storeReadTimeout)
	defer cancelRead()
	return db.Write(readCtx, func(tx *sql.Tx) error {
		var raw string
		if err := tx.QueryRowContext(readCtx, `SELECT keyservers_published FROM pgp_keypairs WHERE fingerprint = ?`, fingerprint).Scan(&raw); err != nil {
			return fmt.Errorf("pgp: load keyservers_published: %w", err)
		}
		published := map[string]int64{}
		_ = json.Unmarshal([]byte(raw), &published)
		published[host] = publishedAt.Unix()
		encoded, err := json.Marshal(published)
		if err != nil {
			return fmt.Errorf("pgp: encode keyservers_published: %w", err)
		}
		if _, err := tx.ExecContext(readCtx, `UPDATE pgp_keypairs SET keyservers_published = ? WHERE fingerprint = ?`, string(encoded), fingerprint); err != nil {
			return fmt.Errorf("pgp: persist keyservers_published: %w", err)
		}
		if _, err := tx.ExecContext(readCtx, `UPDATE security_pgp_key_metadata SET keyservers_published = ? WHERE id = 1 AND fingerprint = ?`, string(encoded), fingerprint); err != nil {
			return fmt.Errorf("pgp: persist active keyserver metadata: %w", err)
		}
		return nil
	})
}

// keyserversState is the on-disk shape of {config_dir}/security/keyservers.state
// (AI.md PART 11 "Backup Integration (PART 21)": "Per-keyserver publish
// state, so a restore doesn't double-submit.").
type keyserversState struct {
	Fingerprint string                    `json:"fingerprint"`
	Published   map[string]int64          `json:"published"`
	Retries     map[string]KeyserverRetry `json:"retries,omitempty"`
}

// KeyserverRetry stores durable retry state for one configured keyserver.
type KeyserverRetry struct {
	AttemptCount int       `json:"attempt_count"`
	NextAttempt  time.Time `json:"next_attempt"`
}

var keyserversStateMu sync.Mutex

// WriteKeyserversState mirrors the DB's keyservers_published map to
// {config_dir}/security/keyservers.state. Called after a successful publish
// so a backup taken afterward carries the same state a restore needs to
// avoid re-submitting to keyservers that already have the key.
func WriteKeyserversState(configDir, fingerprint string, published map[string]int64) error {
	keyserversStateMu.Lock()
	defer keyserversStateMu.Unlock()
	dir, err := SecurityDir(configDir)
	if err != nil {
		return err
	}

	state := keyserversState{Fingerprint: fingerprint, Published: published}
	if previous, readErr := readKeyserversState(configDir); readErr == nil {
		if previous.Fingerprint == fingerprint {
			state.Retries = previous.Retries
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	return writeKeyserversStateFile(dir, state)
}

// ScheduleKeyserverRetry persists the next retry time without replacing the
// successful-publish entries already recorded in keyservers.state.
func ScheduleKeyserverRetry(configDir, fingerprint, host string, retry KeyserverRetry) error {
	keyserversStateMu.Lock()
	defer keyserversStateMu.Unlock()
	dir, err := SecurityDir(configDir)
	if err != nil {
		return err
	}
	state, err := readKeyserversState(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if state.Fingerprint != fingerprint {
		state = keyserversState{Fingerprint: fingerprint, Published: make(map[string]int64), Retries: make(map[string]KeyserverRetry)}
	}
	if state.Retries == nil {
		state.Retries = make(map[string]KeyserverRetry)
	}
	state.Retries[host] = retry
	return writeKeyserversStateFile(dir, state)
}

// DueKeyserverRetries returns only retry entries whose persisted next_attempt
// time has passed for the active fingerprint.
func DueKeyserverRetries(configDir, fingerprint string, now time.Time) (map[string]KeyserverRetry, error) {
	keyserversStateMu.Lock()
	defer keyserversStateMu.Unlock()
	state, err := readKeyserversState(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if state.Fingerprint != fingerprint {
		return nil, nil
	}
	due := make(map[string]KeyserverRetry)
	for host, retry := range state.Retries {
		if !retry.NextAttempt.After(now) {
			due[host] = retry
		}
	}
	return due, nil
}

// ClearKeyserverRetry removes retry state after success or a final failure.
func ClearKeyserverRetry(configDir, fingerprint, host string) error {
	keyserversStateMu.Lock()
	defer keyserversStateMu.Unlock()
	dir, err := SecurityDir(configDir)
	if err != nil {
		return err
	}
	state, err := readKeyserversState(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if state.Fingerprint != fingerprint {
		return nil
	}
	delete(state.Retries, host)
	return writeKeyserversStateFile(dir, state)
}

func readKeyserversState(configDir string) (keyserversState, error) {
	data, err := os.ReadFile(filepath.Join(configDir, SecurityDirName, keyserversFile))
	if err != nil {
		return keyserversState{}, err
	}
	var state keyserversState
	if err := json.Unmarshal(data, &state); err != nil {
		return keyserversState{}, fmt.Errorf("pgp: decode keyservers state: %w", err)
	}
	return state, nil
}

func writeKeyserversStateFile(dir string, state keyserversState) error {
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("pgp: encode keyservers state: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".keyservers-*.tmp")
	if err != nil {
		return fmt.Errorf("pgp: create keyservers state temp file: %w", err)
	}
	name := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("pgp: secure keyservers state: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("pgp: write keyservers state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("pgp: sync keyservers state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("pgp: close keyservers state: %w", err)
	}
	if err := os.Rename(name, filepath.Join(dir, keyserversFile)); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("pgp: write keyservers state: %w", err)
	}
	return nil
}

// ReadKeyserversState reads {config_dir}/security/keyservers.state. Returns
// (nil, nil) if the file does not exist (no publishes have happened yet, or
// this is a fresh restore predating the feature). Callers use this on
// restore to avoid re-publishing to keyservers already recorded here.
func ReadKeyserversState(configDir, fingerprint string) (map[string]int64, error) {
	keyserversStateMu.Lock()
	defer keyserversStateMu.Unlock()
	state, err := readKeyserversState(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("pgp: read keyservers state: %w", err)
	}

	if state.Fingerprint != fingerprint {
		return nil, nil
	}
	return state.Published, nil
}
