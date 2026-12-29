package run

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/apimgr/ipgaze/src/config"
	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Backup encryption per AI.md PART 21:
// - Algorithm: AES-256-GCM
// - Key Derivation: Argon2id (password -> 256-bit key)
// - File Extension: .tar.gz (unencrypted) or .tar.gz.enc (encrypted)
// - Password Storage: never persisted by this code path beyond the
//   optionally-configured secrets.yml value; interactive prompts are never
//   echoed and are never accepted via a CLI flag.

const (
	backupSaltLen         = 16
	backupNonceLen        = 12
	backupHeaderMagic     = "BKUP1"
	backupHeaderFixedLen  = 55
	backupMinArgonMemory  = 8192
	backupMaxArgonMemory  = 1048576
	backupMinArgonTime    = 1
	backupMaxArgonTime    = 10
	backupMinArgonThreads = 1
	backupMaxArgonThreads = 16
	// AES-256
	backupKeyLen = 32
)

var errBackupPasswordMismatch = errors.New("password_mismatch")

// BackupRestoreLimits bounds archive memory and disk expansion during restore.
type BackupRestoreLimits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int
	MaxPathLength   int
	MaxFileSize     int64
	MaxRatio        int64
}

func defaultBackupRestoreLimits() BackupRestoreLimits {
	return BackupRestoreLimits{MaxArchiveSize: 20 << 30, MaxExpandedSize: 50 << 30, MaxFiles: 1000000, MaxPathLength: 4096}
}

// Argon2id tuning per OWASP minimum recommendations for interactive use.
const (
	backupArgonTime = 3
	// 64 MiB
	backupArgonMemory  = 64 * 1024
	backupArgonThreads = 4
)

// deriveBackupKey derives a 256-bit AES key from a password and archive KDF parameters.
func deriveBackupKeyWithParams(password string, salt []byte, memory, iterations, threads uint32) []byte {
	return argon2.IDKey([]byte(password), salt, iterations, memory, uint8(threads), backupKeyLen)
}

func deriveBackupKey(password string, salt []byte) []byte {
	return deriveBackupKeyWithParams(password, salt, backupArgonMemory, backupArgonTime, backupArgonThreads)
}

type backupEncryptionHeader struct {
	salt                        []byte
	memory, iterations, threads uint32
	nonce                       []byte
	keyID                       string
	baseName                    string
	raw                         []byte
}

func backupKeyID(key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return hex.EncodeToString(mac.Sum(nil)[:4])
}

func readBackupEncryptionHeader(data []byte) (backupEncryptionHeader, error) {
	if len(data) < backupHeaderFixedLen || string(data[:5]) != backupHeaderMagic {
		return backupEncryptionHeader{}, errors.New("corrupt backup header: missing BKUP1 header")
	}
	header := backupEncryptionHeader{salt: append([]byte(nil), data[5:21]...), memory: binary.BigEndian.Uint32(data[21:25]), iterations: binary.BigEndian.Uint32(data[25:29]), threads: binary.BigEndian.Uint32(data[29:33]), nonce: append([]byte(nil), data[33:45]...), keyID: string(data[45:53])}
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > 255 || len(data) < backupHeaderFixedLen+baseLen+16 {
		return backupEncryptionHeader{}, errors.New("corrupt backup header: invalid base name length or truncated header")
	}
	keyIDBytes, keyIDErr := hex.DecodeString(header.keyID)
	if keyIDErr != nil || len(keyIDBytes) != 4 || strings.ToLower(header.keyID) != header.keyID {
		return backupEncryptionHeader{}, errors.New("corrupt backup header: invalid key identifier")
	}
	if baseLen > 0 {
		name := string(data[55 : 55+baseLen])
		if !utf8.ValidString(name) || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
			return backupEncryptionHeader{}, errors.New("corrupt backup header: invalid base filename")
		}
		header.baseName = name
	}
	if header.memory < backupMinArgonMemory || header.memory > backupMaxArgonMemory || header.iterations < backupMinArgonTime || header.iterations > backupMaxArgonTime || header.threads < backupMinArgonThreads || header.threads > backupMaxArgonThreads || header.memory < 8*header.threads {
		return backupEncryptionHeader{}, errors.New("corrupt backup header: Argon2id parameters exceed allowed bounds")
	}
	header.raw = data[:backupHeaderFixedLen+baseLen]
	return header, nil
}

// encryptBackupArchive writes the authenticated BKUP1 header and ciphertext.
// An optional base filename identifies an incremental archive in cleartext.
func encryptBackupArchive(plaintext []byte, password string, baseNames ...string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("encryptBackupArchive: empty password")
	}
	salt := make([]byte, backupSaltLen)
	if _, err := io.ReadFull(cryptorand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, backupNonceLen)
	if _, err := io.ReadFull(cryptorand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	baseName := ""
	if len(baseNames) > 0 && baseNames[0] != "" {
		baseName = baseNames[0]
	}
	if len(baseName) > 255 || !utf8.ValidString(baseName) || strings.ContainsAny(baseName, `/\\`) {
		return nil, errors.New("encryptBackupArchive: invalid base filename")
	}
	key := deriveBackupKey(password, salt)
	header := make([]byte, 0, backupHeaderFixedLen+len(baseName))
	header = append(header, backupHeaderMagic...)
	header = append(header, salt...)
	var field [4]byte
	binary.BigEndian.PutUint32(field[:], backupArgonMemory)
	header = append(header, field[:]...)
	binary.BigEndian.PutUint32(field[:], backupArgonTime)
	header = append(header, field[:]...)
	binary.BigEndian.PutUint32(field[:], backupArgonThreads)
	header = append(header, field[:]...)
	header = append(header, nonce...)
	header = append(header, backupKeyID(key)...)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(baseName)))
	header = append(header, length[:]...)
	header = append(header, baseName...)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, header)
	return append(header, ciphertext...), nil
}

// decryptBackupArchive validates attacker-controlled KDF parameters before
// deriving a key and authenticates the complete cleartext header as GCM AAD.
func decryptBackupArchive(data []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("decryptBackupArchive: empty password")
	}
	header, err := readBackupEncryptionHeader(data)
	if err != nil {
		return nil, err
	}
	key := deriveBackupKeyWithParams(password, header.salt, header.memory, header.iterations, header.threads)
	if !hmac.Equal([]byte(backupKeyID(key)), []byte(header.keyID)) {
		return nil, fmt.Errorf("%w: archive key identifier does not match", errBackupPasswordMismatch)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	plaintext, err := gcm.Open(nil, header.nonce, data[len(header.raw):], header.raw)
	if err != nil {
		return nil, fmt.Errorf("decrypt: wrong password or corrupted archive: %w", err)
	}
	return plaintext, nil
}

// promptBackupPassword reads a password from the controlling terminal without
// echoing it. Per AI.md PART 21 there is no password flag — passwords on the
// command line leak via shell history and process lists.
func promptBackupPassword(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("promptBackupPassword: stdin is not a terminal; cannot prompt for a password")
	}
	fmt.Print(prompt)
	pwBytes, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(pwBytes), nil
}

func backupPasswordFromEnvOrPrompt(envName, prompt string) (string, error) {
	if password, ok := os.LookupEnv(envName); ok {
		if password == "" {
			return "", fmt.Errorf("%s is set but empty", envName)
		}
		return password, nil
	}
	return promptBackupPassword(prompt)
}

func newBackupPasswordFromEnvOrPrompt(envName string, prompt func(string) (string, error)) (string, error) {
	if password, ok := os.LookupEnv(envName); ok {
		if password == "" {
			return "", fmt.Errorf("%s is set but empty", envName)
		}
		return password, nil
	}
	password, err := prompt("Enter new scheduled-backup password: ")
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", errors.New("new scheduled-backup password must not be empty")
	}
	confirmation, err := prompt("Confirm new scheduled-backup password: ")
	if err != nil {
		return "", err
	}
	if confirmation != password {
		return "", errors.New("scheduled-backup password confirmation does not match")
	}
	return password, nil
}

// resolveBackupEncryptionPassword decides whether a backup should be
// encrypted and, if so, returns the password to use. Per AI.md PART 21:
//   - Compliance disabled, no password configured -> unencrypted
//   - Compliance disabled, password configured    -> encrypted
//   - Compliance enabled, no password configured   -> blocked
//   - Compliance enabled, password configured       -> encrypted (required)
//
// Backup creation always uses the configured password and never prompts.
func resolveBackupEncryptionPassword(cfg *config.AppConfig, _ bool) (string, error) {
	if cfg == nil {
		return "", nil
	}
	compliance := cfg.Compliance.IsEnabled()
	configured, err := config.ResolveBackupEncryptionPassword(cfg)
	if err != nil {
		return "", err
	}
	if configured != "" {
		return configured, nil
	}
	if compliance {
		return "", errors.New("compliance mode enabled: backups are blocked until backup.encryption.password is configured")
	}
	return "", nil
}

// backupArchiveLayout describes which directories a specific backup archive
// includes. Per AI.md PART 21, backups are non-credential by default: the
// secrets.yml copy blanks the host token and backup password, SSL private keys
// and the full data directory are excluded unless --include-ssl / --include-data
// is set, and a local server.db is included only for the SQLite driver.
type backupArchiveLayout struct {
	configDir      string
	dataDir        string
	dbDir          string
	dbSnapshotPath string
	cacheDir       string
	cacheDBPath    string
	sourceDriver   string
	includeSSL     bool
	includeData    bool
}

// backupFileRecord describes one regular file in a full or incremental
// archive. Paths use slash separators and are relative to the archive root.
type backupFileRecord struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"`
	SHA256  string `json:"sha256"`
	data    []byte `json:"-"`
}

func (l backupArchiveLayout) sslDir() string {
	return filepath.Join(l.configDir, "ssl")
}

// dbNestedInData reports whether dbDir sits inside dataDir. The relationship
// varies per platform/privilege branch (src/paths/paths.go) — e.g. Linux
// root/user and macOS user nest db/ under the data dir, while Windows root,
// macOS root, and container mode keep them as independent siblings — so this
// must be detected at runtime rather than assumed fixed.
func (l backupArchiveLayout) dbNestedInData() bool {
	return isUnderDir(l.dbDir, l.dataDir)
}

func (l backupArchiveLayout) connectionTLSFiles() []string {
	if l.includeSSL {
		return nil
	}
	if l.configDir == "" {
		return nil
	}
	var candidates []string
	configFiles, _ := selectedBackupConfigFiles(l)
	for _, path := range configFiles {
		if filepath.Ext(path) != ".yml" && filepath.Ext(path) != ".yaml" {
			continue
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		collectConnectionTLSPaths(document.Content[0], "", &candidates)
	}
	root, err := filepath.Abs(l.sslDir())
	if err != nil {
		return nil
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	files := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		path := candidate
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		path, err = filepath.Abs(path)
		if err != nil {
			continue
		}
		linkInfo, err := os.Lstat(path)
		if err != nil || linkInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || seen[path] {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		seen[path] = true
		files = append(files, path)
	}
	sort.Strings(files)
	return files
}

func collectConnectionTLSPaths(node *yaml.Node, prefix string, paths *[]string) {
	if node == nil {
		return
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index].Value, node.Content[index+1]
			full := key
			if prefix != "" {
				full = prefix + "." + key
			}
			switch full {
			case "cache.tls_ca", "cache.tls_cert", "cache.tls_key",
				"server.logs.remote.syslog.tls.ca_file", "server.logs.remote.syslog.tls.client_cert_file", "server.logs.remote.syslog.tls.client_key_file":
				if value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) != "" {
					*paths = append(*paths, strings.TrimSpace(value.Value))
				}
			default:
				collectConnectionTLSPaths(value, full, paths)
			}
		}
		return
	}
	for _, child := range node.Content {
		collectConnectionTLSPaths(child, prefix, paths)
	}
}

// dataExcludes returns runtime database files and subtrees to skip when
// hashing or archiving dataDir.
func (l backupArchiveLayout) dataExcludes() []string {
	var excludes []string
	if l.dbNestedInData() {
		excludes = append(excludes, l.dbDir)
	}
	if l.isRemoteDatabase() && isUnderDir(l.cacheDBPath, l.dataDir) {
		excludes = append(excludes,
			l.cacheDBPath,
			l.cacheDBPath+"-wal",
			l.cacheDBPath+"-shm",
			l.cacheDBPath+"-journal",
		)
	}
	return excludes
}

// isUnderDir reports whether path equals dir or is nested inside it.
func isUnderDir(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	cleanPath := filepath.Clean(path)
	cleanDir := filepath.Clean(dir)
	return cleanPath == cleanDir || strings.HasPrefix(cleanPath, cleanDir+string(filepath.Separator))
}

// isExcludedPath reports whether p falls under any of the given excludes.
func isExcludedPath(p string, excludes []string) bool {
	for _, ex := range excludes {
		if isUnderDir(p, ex) {
			return true
		}
	}
	return false
}

// fileExists reports whether p exists and is a regular file.
func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// dirExists reports whether p exists and is a directory.
func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// backupArchiveContents returns the manifest.json "contents" list reflecting
// what this specific archive actually includes (AI.md PART 21 Backup
// Contents table) — dynamic per the layout's flags and what exists on disk,
// never a hardcoded list.
func backupArchiveContents(layout backupArchiveLayout) []string {
	contents := []string{"app_secrets.json"}
	if layout.configDir != "" && fileExists(filepath.Join(layout.configDir, "server.yml")) {
		contents = append(contents, "server.yml")
	}
	if layout.configDir != "" && fileExists(filepath.Join(layout.configDir, "secrets.yml")) {
		contents = append(contents, "secrets.yml")
	}
	if layout.dataDir != "" && dirExists(filepath.Join(layout.dataDir, "assets")) {
		contents = append(contents, "assets/")
	}
	dropInDir := ""
	if layout.configDir != "" {
		dropInDir = config.ConfigDropInDirectory(layout.configDir)
	}
	if dropInDir != "" && dirExists(dropInDir) {
		contents = append(contents, filepath.Base(dropInDir)+"/")
	}
	if !layout.isRemoteDatabase() && fileExists(backupDatabaseSourcePath(layout)) {
		contents = append(contents, "server.db")
	}
	if layout.configDir != "" && dirExists(filepath.Join(layout.configDir, "template")) {
		contents = append(contents, "template/")
	}
	if layout.configDir != "" && (fileExists(filepath.Join(layout.configDir, "security", "pgp.pub.asc")) ||
		fileExists(filepath.Join(layout.configDir, "security", "pgp.priv.asc.enc")) ||
		fileExists(filepath.Join(layout.configDir, "security", "keyservers.state"))) {
		contents = append(contents, "security/")
	}
	if layout.configDir != "" && layout.includeSSL && dirExists(layout.sslDir()) {
		contents = append(contents, "ssl/")
	} else if layout.configDir != "" && len(layout.connectionTLSFiles()) > 0 {
		contents = append(contents, "connection TLS files")
	}
	if layout.configDir != "" {
		var externalFiles []backupFileRecord
		if err := addExternalTLSFiles(layout, filepath.Base(layout.configDir), &externalFiles); err == nil && len(externalFiles) > 0 {
			contents = append(contents, "ssl-external/")
		}
	}
	if layout.dataDir != "" && layout.includeData && dirExists(layout.dataDir) {
		contents = append(contents, "data/")
	}
	return contents
}

func (layout backupArchiveLayout) isRemoteDatabase() bool {
	driver := strings.ToLower(strings.TrimSpace(layout.sourceDriver))
	if driver != "" {
		return driver != "sqlite"
	}
	return layout.cacheDBPath != ""
}

func ensureBackupSourceDriver(manifest map[string]interface{}, layout backupArchiveLayout) {
	if _, ok := manifest["source_driver"]; ok {
		return
	}
	driver := strings.ToLower(strings.TrimSpace(layout.sourceDriver))
	if driver == "" {
		if layout.isRemoteDatabase() {
			driver = "libsql"
		} else {
			driver = "sqlite"
		}
	}
	manifest["source_driver"] = driver
}

// computeBackupContentChecksum returns the canonical SHA-256 hex digest of every
// file this layout includes: configDir (minus ssl/ unless included), local
// SQLite dbDir, then dataDir (minus dbDir's subtree) if includeData. Used both to
// populate manifest.json's sha256 field at backup time and to re-verify
// content integrity after extraction (AI.md PART 21 verification: "Checksum
// valid").
func computeBackupContentChecksum(layout backupArchiveLayout) (string, error) {
	files, err := collectBackupFiles(layout)
	if err != nil {
		return "", err
	}
	return checksumBackupFiles(files), nil
}

// collectBackupFiles reads the exact regular-file set represented by layout.
// It keeps each file's data in memory so an incremental archive is built from
// one captured state and never needs an unencrypted staging file on disk.
func backupDatabaseSourcePath(layout backupArchiveLayout) string {
	if layout.dbSnapshotPath != "" {
		return layout.dbSnapshotPath
	}
	if layout.dbDir == "" {
		return ""
	}
	return filepath.Join(layout.dbDir, "server.db")
}

func collectBackupFiles(layout backupArchiveLayout) ([]backupFileRecord, error) {
	var files []backupFileRecord
	walk := func(root, prefix string, excludes ...string) error {
		info, err := os.Stat(root)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", root, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", root)
		}
		return filepath.Walk(root, func(path string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if isExcludedPath(path, excludes) {
				if fi.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			name := prefix
			if rel != "." {
				name = filepath.Join(prefix, rel)
			}
			name = filepath.ToSlash(name)
			data, err := os.ReadFile(path)
			if err != nil {
				return backupSelectedReadError(path, fi, err)
			}
			digest := sha256.Sum256(data)
			files = append(files, backupFileRecord{
				Path: name, Size: int64(len(data)), ModTime: fi.ModTime().Unix(),
				SHA256: hex.EncodeToString(digest[:]), data: data,
			})
			return nil
		})
	}
	configPrefix := filepath.Base(layout.configDir)
	if layout.configDir != "" {
		for _, name := range []string{"server.yml", "secrets.yml"} {
			path := filepath.Join(layout.configDir, name)
			if err := addBackupSourceFile(path, filepath.ToSlash(filepath.Join(configPrefix, name)), name == "secrets.yml", &files); err != nil {
				return nil, err
			}
		}
		dropInDir := config.ConfigDropInDirectory(layout.configDir)
		if err := walk(dropInDir, filepath.ToSlash(filepath.Join(configPrefix, filepath.Base(dropInDir)))); err != nil {
			return nil, err
		}
		if err := walk(filepath.Join(layout.configDir, "template"), filepath.ToSlash(filepath.Join(configPrefix, "template"))); err != nil {
			return nil, err
		}
		for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc", "keyservers.state"} {
			path := filepath.Join(layout.configDir, "security", name)
			if err := addBackupSourceFile(path, filepath.ToSlash(filepath.Join(configPrefix, "security", name)), false, &files); err != nil {
				return nil, err
			}
		}
		if layout.includeSSL {
			if err := walk(layout.sslDir(), filepath.ToSlash(filepath.Join(configPrefix, "ssl"))); err != nil {
				return nil, err
			}
		} else {
			sslRoot, err := filepath.Abs(layout.sslDir())
			if err != nil {
				return nil, err
			}
			for _, path := range layout.connectionTLSFiles() {
				relative, err := filepath.Rel(sslRoot, path)
				if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
					return nil, fmt.Errorf("connection TLS file %q escapes config SSL directory", path)
				}
				archivePath := filepath.ToSlash(filepath.Join(configPrefix, "ssl", relative))
				if err := addBackupSourceFile(path, archivePath, false, &files); err != nil {
					return nil, err
				}
			}
		}
		if err := addExternalTLSFiles(layout, configPrefix, &files); err != nil {
			return nil, err
		}
	}
	assetsDir := ""
	if layout.dataDir != "" {
		assetsDir = filepath.Join(layout.dataDir, "assets")
		if err := walk(assetsDir, filepath.ToSlash(filepath.Join(filepath.Base(layout.dataDir), "assets"))); err != nil {
			return nil, err
		}
	}
	if databasePath := backupDatabaseSourcePath(layout); databasePath != "" && !layout.isRemoteDatabase() {
		if err := addBackupSourceFile(databasePath, "db/server.db", false, &files); err != nil {
			return nil, err
		}
	}
	if layout.includeData && layout.dataDir != "" {
		if err := walk(layout.dataDir, filepath.Base(layout.dataDir), append(layout.dataExcludes(), assetsDir)...); err != nil {
			return nil, err
		}
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

type backupExternalTLSPath struct {
	name string
	path string
}

func addExternalTLSFiles(layout backupArchiveLayout, configPrefix string, files *[]backupFileRecord) error {
	var candidates []backupExternalTLSPath
	configPaths, err := selectedBackupConfigFiles(layout)
	if err != nil {
		return fmt.Errorf("select TLS config files: %w", err)
	}
	dropInDir := config.ConfigDropInDirectory(layout.configDir)
	sort.SliceStable(configPaths, func(i, j int) bool {
		rank := func(path string) int {
			if filepath.Base(path) == "server.yml" {
				return 0
			}
			if isUnderDir(path, dropInDir) {
				return 1
			}
			return 2
		}
		left, right := rank(configPaths[i]), rank(configPaths[j])
		if left != right {
			return left < right
		}
		return configPaths[i] < configPaths[j]
	})
	for _, configPath := range configPaths {
		if filepath.Ext(configPath) != ".yml" && filepath.Ext(configPath) != ".yaml" {
			continue
		}
		data, err := os.ReadFile(configPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return backupSelectedReadError(configPath, nil, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse selected TLS config %s: %w", configPath, err)
		}
		if len(document.Content) > 0 {
			collectExternalTLSPaths(document.Content[0], "", &candidates)
		}
	}
	sslRoot, err := filepath.Abs(layout.sslDir())
	if err != nil {
		return err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(sslRoot); resolveErr == nil {
		sslRoot = resolved
	}
	seen := make(map[string]bool)
	seenName := make(map[string]bool)
	for index := len(candidates) - 1; index >= 0; index-- {
		candidate := candidates[index]
		if strings.TrimSpace(candidate.path) == "" || seenName[candidate.name] {
			continue
		}
		path := candidate.path
		if !filepath.IsAbs(path) {
			path = filepath.Join(layout.configDir, path)
		}
		path, err = filepath.Abs(path)
		if err != nil {
			return err
		}
		if resolved, resolveErr := filepath.EvalSymlinks(path); resolveErr == nil {
			path = resolved
		}
		if isUnderDir(path, sslRoot) || seen[path] {
			continue
		}
		seen[path] = true
		seenName[candidate.name] = true
		archiveName := candidate.name + ".pem"
		if err := addBackupSourceFile(path, filepath.ToSlash(filepath.Join(configPrefix, "ssl-external", archiveName)), false, files); err != nil {
			return err
		}
	}
	return nil
}

func collectExternalTLSPaths(node *yaml.Node, prefix string, paths *[]backupExternalTLSPath) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		if (full == "ssl.cert" || full == "ssl.key" || full == "server.ssl.cert" || full == "server.ssl.key") && value.Kind == yaml.ScalarNode {
			name := "cert"
			if strings.HasSuffix(full, ".key") {
				name = "key"
			}
			*paths = append(*paths, backupExternalTLSPath{name: name, path: strings.TrimSpace(value.Value)})
			continue
		}
		collectExternalTLSPaths(value, full, paths)
	}
}

func selectedBackupConfigFiles(layout backupArchiveLayout) ([]string, error) {
	paths := make([]string, 0)
	if layout.configDir == "" {
		return paths, nil
	}
	for _, name := range []string{"server.yml", "secrets.yml"} {
		path := filepath.Join(layout.configDir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", path, err)
		}
		if info.Mode().IsRegular() {
			paths = append(paths, path)
		}
	}
	dropInDir := config.ConfigDropInDirectory(layout.configDir)
	info, err := os.Lstat(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat %s: %w", dropInDir, err)
	}
	if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		err = filepath.Walk(dropInDir, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if info.Mode().IsRegular() {
				paths = append(paths, path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk selected drop-in directory: %w", err)
		}
	}
	sort.Strings(paths)
	return paths, nil
}

func addBackupSourceFile(path, archivePath string, redactSecrets bool, files *[]backupFileRecord) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("selected backup path %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return backupSelectedReadError(path, info, err)
	}
	if redactSecrets {
		data, err = redactBackupSecrets(data)
		if err != nil {
			return fmt.Errorf("redact backup secrets: %w", err)
		}
	}
	digest := sha256.Sum256(data)
	*files = append(*files, backupFileRecord{
		Path: filepath.ToSlash(archivePath), Size: int64(len(data)), ModTime: info.ModTime().Unix(),
		SHA256: hex.EncodeToString(digest[:]), data: data,
	})
	return nil
}

func backupSelectedReadError(path string, info os.FileInfo, readErr error) error {
	if info == nil {
		info, _ = os.Lstat(path)
	}
	owner := "unknown"
	mode := os.FileMode(0)
	if info != nil {
		mode = info.Mode().Perm()
		value := reflect.ValueOf(info.Sys())
		if value.IsValid() && value.Kind() == reflect.Pointer && !value.IsNil() {
			value = value.Elem()
		}
		if value.IsValid() && value.Kind() == reflect.Struct {
			uid := value.FieldByName("Uid")
			if uid.IsValid() && uid.CanUint() {
				owner = fmt.Sprint(uid.Uint())
			}
		}
	}
	runningAs := "unknown"
	if current, err := user.Current(); err == nil && current.Uid != "" {
		runningAs = current.Uid
	}
	return fmt.Errorf("open %s: %w (owner %s, mode %04o, running as %s)", path, readErr, owner, mode, runningAs)
}

// redactBackupSecrets blanks credentials that must remain local to the source
// host. It edits only the in-memory YAML copy captured for the archive.
func redactBackupSecrets(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse secrets.yml: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("secrets.yml root must be a mapping")
	}
	root := document.Content[0]
	server := yamlMappingValue(root, "server")
	if server != nil {
		if server.Kind != yaml.MappingNode {
			return nil, errors.New("secrets.yml server section must be a mapping")
		}
		blankYAMLValue(yamlMappingValue(server, "token"))
		legacyBackup := yamlMappingValue(server, "backup")
		if legacyBackup != nil {
			if legacyBackup.Kind != yaml.MappingNode {
				return nil, errors.New("secrets.yml server.backup section must be a mapping")
			}
			blankYAMLValue(yamlMappingValue(legacyBackup, "encryption_password"))
			legacyEncryption := yamlMappingValue(legacyBackup, "encryption")
			if legacyEncryption != nil && legacyEncryption.Kind == yaml.MappingNode {
				blankYAMLValue(yamlMappingValue(legacyEncryption, "password"))
				blankYAMLValue(yamlMappingValue(legacyEncryption, "encryption_password"))
			}
		}
	}
	backup := yamlMappingValue(root, "backup")
	if backup != nil {
		if backup.Kind != yaml.MappingNode {
			return nil, errors.New("secrets.yml backup section must be a mapping")
		}
		encryption := yamlMappingValue(backup, "encryption")
		if encryption != nil {
			if encryption.Kind != yaml.MappingNode {
				return nil, errors.New("secrets.yml backup.encryption section must be a mapping")
			}
			blankYAMLValue(yamlMappingValue(encryption, "password"))
		}
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return nil, fmt.Errorf("encode redacted secrets.yml: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, fmt.Errorf("finish redacted secrets.yml: %w", err)
	}
	return output.Bytes(), nil
}

func restoreExternalTLSFiles(configDir, finalConfigDir string) error {
	externalDir := filepath.Join(configDir, "ssl-external")
	certSource, err := backupTempPath(configDir, "ssl-external/cert.pem")
	if err != nil {
		return err
	}
	keySource, err := backupTempPath(configDir, "ssl-external/key.pem")
	if err != nil {
		return err
	}
	certInfo, certErr := os.Lstat(certSource)
	keyInfo, keyErr := os.Lstat(keySource)
	if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		return nil
	}
	if certErr != nil && !os.IsNotExist(certErr) {
		return fmt.Errorf("inspect archived external certificate: %w", certErr)
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return fmt.Errorf("inspect archived external key: %w", keyErr)
	}
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		return fmt.Errorf("create restored SSL directory: %w", err)
	}
	certTarget, err := backupTempPath(configDir, "ssl/external-cert.pem")
	if err != nil {
		return err
	}
	keyTarget, err := backupTempPath(configDir, "ssl/external-key.pem")
	if err != nil {
		return err
	}
	if certErr == nil {
		if !certInfo.Mode().IsRegular() {
			return errors.New("archived external certificate is not a regular file")
		}
		if err := restoreCopyFile(certSource, certTarget, 0o644); err != nil {
			return err
		}
	}
	if keyErr == nil {
		if !keyInfo.Mode().IsRegular() {
			return errors.New("archived external key is not a regular file")
		}
		if err := restoreCopyFile(keySource, keyTarget, 0o600); err != nil {
			return err
		}
	}
	serverPath, err := backupTempPath(configDir, "server.yml")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(serverPath)
	if err != nil {
		return fmt.Errorf("read restored server.yml for external TLS paths: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse restored server.yml for external TLS paths: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("restored server.yml root must be a mapping")
	}
	root := document.Content[0]
	ssl := yamlMappingValue(root, "ssl")
	if ssl == nil {
		ssl = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "ssl"}, ssl)
	}
	if ssl.Kind != yaml.MappingNode {
		return errors.New("restored ssl settings must be a mapping")
	}
	if certErr == nil {
		setYAMLMappingValue(ssl, "cert", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: filepath.Join(finalConfigDir, "ssl", "external-cert.pem")})
	}
	if keyErr == nil {
		setYAMLMappingValue(ssl, "key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: filepath.Join(finalConfigDir, "ssl", "external-key.pem")})
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return fmt.Errorf("encode restored server.yml TLS paths: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("finish restored server.yml TLS paths: %w", err)
	}
	if err := os.WriteFile(serverPath, output.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write restored server.yml TLS paths: %w", err)
	}
	if err := os.Remove(certSource); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove staged external certificate: %w", err)
	}
	if err := os.Remove(keySource); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove staged external key: %w", err)
	}
	if err := os.Remove(externalDir); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove staged external TLS directory: %w", err)
	}
	return nil
}

func yamlMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func blankYAMLValue(value *yaml.Node) {
	if value == nil {
		return
	}
	value.Kind = yaml.ScalarNode
	value.Tag = "!!str"
	value.Value = ""
	value.Content = nil
	value.Style = yaml.DoubleQuotedStyle
}

// restoreBackupOperatorToken writes the target host's operator token into the
// extracted secrets file before the restored config replaces the live one.
func restoreBackupOperatorToken(configDir, token string) error {
	if token == "" {
		return errors.New("target operator token is empty")
	}
	path, err := backupTempPath(configDir, "secrets.yml")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read extracted secrets.yml: %w", err)
	}
	var document yaml.Node
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse extracted secrets.yml: %w", err)
		}
	} else {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if len(document.Content) == 0 {
		return errors.New("extracted secrets.yml document is empty")
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return errors.New("extracted secrets.yml root must be a mapping")
	}
	server := yamlMappingValue(root, "server")
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	} else if server.Kind != yaml.MappingNode {
		return errors.New("extracted secrets.yml server section must be a mapping")
	}
	setYAMLMappingValue(server, "token", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token})
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return fmt.Errorf("encode extracted secrets.yml: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("finish extracted secrets.yml: %w", err)
	}
	if err := os.WriteFile(path, output.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write extracted secrets.yml: %w", err)
	}
	return nil
}

func setYAMLMappingValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func checksumBackupFiles(files []backupFileRecord) string {
	ordered := append([]backupFileRecord(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	h := sha256.New()
	for _, file := range ordered {
		_, _ = io.WriteString(h, file.SHA256+"  "+file.Path+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

func backupFileManifest(files []backupFileRecord) []backupFileRecord {
	manifest := make([]backupFileRecord, len(files))
	for i, file := range files {
		manifest[i] = backupFileRecord{Path: file.Path, Size: file.Size, ModTime: file.ModTime, SHA256: file.SHA256}
	}
	return manifest
}

// buildBackupArchive assembles an in-memory tar.gz containing manifest.json,
// the config directory (minus ssl/ unless layout.includeSSL), a fixed "db"
// entry for layout.dbDir (always included per AI.md PART 21), and the data
// directory only when layout.includeData is set. Building in memory (rather
// than shelling out to tar against a disk file) lets the caller encrypt the
// bytes before anything unencrypted touches disk. manifest["sha256"] and
// manifest["contents"] are populated from the layout actually archived.
func buildBackupArchive(manifest map[string]interface{}, layout backupArchiveLayout) ([]byte, error) {
	files, err := collectBackupFiles(layout)
	if err != nil {
		return nil, fmt.Errorf("collect backup files: %w", err)
	}
	return buildBackupArchiveFromFiles(manifest, layout, files)
}

func buildBackupArchiveFromFiles(manifest map[string]interface{}, layout backupArchiveLayout, files []backupFileRecord) ([]byte, error) {
	ensureBackupSourceDriver(manifest, layout)
	checksum := checksumBackupFiles(files)
	manifest["sha256"] = checksum
	manifest["type"] = "full"
	if _, ok := manifest["snapshot_at"]; !ok {
		manifest["snapshot_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	manifest["files"] = backupFileManifest(files)
	manifest["contents"] = backupArchiveContents(layout)

	return encodeBackupFiles(manifest, files)
}

func buildIncrementalBackupArchiveFromFiles(manifest map[string]interface{}, current []backupFileRecord, baseArchiveBytes []byte, baseName, baseSHA256 string, layout backupArchiveLayout) ([]byte, error) {
	ensureBackupSourceDriver(manifest, layout)
	baseManifest, err := readBackupManifest(baseArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("read base manifest: %w", err)
	}
	if kind, _ := baseManifest["type"].(string); kind != "full" {
		return nil, fmt.Errorf("incremental base %q is not a full backup", baseName)
	}
	canonicalBaseDigest, _ := baseManifest["sha256"].(string)
	if len(canonicalBaseDigest) != 64 || baseSHA256 != canonicalBaseDigest {
		return nil, fmt.Errorf("incremental base %q has an invalid sha256 reference", baseName)
	}
	if !backupManifestContentsCompatible(baseManifest, layout) {
		return nil, fmt.Errorf("incremental base %q has different optional contents from the current backup layout", baseName)
	}
	baseFiles, err := parseBackupFileManifest(baseManifest["files"])
	if err != nil {
		return nil, fmt.Errorf("read base file list: %w", err)
	}
	baseByPath := make(map[string]backupFileRecord, len(baseFiles))
	for _, file := range baseFiles {
		baseByPath[file.Path] = file
	}
	currentByPath := make(map[string]backupFileRecord, len(current))
	var changed []backupFileRecord
	for _, file := range current {
		currentByPath[file.Path] = file
		old, exists := baseByPath[file.Path]
		if !exists || old.Size != file.Size || old.ModTime != file.ModTime || old.SHA256 != file.SHA256 {
			changed = append(changed, file)
		}
	}
	deleted := make([]string, 0)
	for path := range baseByPath {
		if _, ok := currentByPath[path]; !ok {
			deleted = append(deleted, path)
		}
	}
	sort.Strings(deleted)
	manifest["type"] = "incremental"
	if _, ok := manifest["snapshot_at"]; !ok {
		manifest["snapshot_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	manifest["base_backup"] = filepath.Base(baseName)
	manifest["base_sha256"] = baseSHA256
	manifest["deleted"] = deleted
	manifest["files"] = backupFileManifest(changed)
	manifest["sha256"] = checksumBackupFiles(changed)
	manifest["contents"] = []string{"incremental"}
	return encodeBackupFiles(manifest, changed)
}

func backupManifestContentsCompatible(manifest map[string]interface{}, layout backupArchiveLayout) bool {
	raw, ok := manifest["contents"].([]interface{})
	if !ok {
		return false
	}
	actual := make([]string, 0, len(raw))
	for _, value := range raw {
		name, ok := value.(string)
		if !ok {
			return false
		}
		actual = append(actual, name)
	}
	expected := backupArchiveContents(layout)
	sort.Strings(actual)
	sort.Strings(expected)
	if len(actual) != len(expected) {
		return false
	}
	for i := range actual {
		if actual[i] != expected[i] {
			return false
		}
	}
	return true
}

func parseBackupFileManifest(value interface{}) ([]backupFileRecord, error) {
	entries, ok := value.([]interface{})
	if !ok {
		return nil, errors.New("files list is missing")
	}
	files := make([]backupFileRecord, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		fields, ok := entry.(map[string]interface{})
		if !ok {
			return nil, errors.New("invalid file record")
		}
		path, ok := fields["path"].(string)
		if !ok || !validBackupArchivePath(path) {
			return nil, fmt.Errorf("invalid file path %q", path)
		}
		if _, exists := seen[path]; exists {
			return nil, fmt.Errorf("duplicate file path %q", path)
		}
		seen[path] = struct{}{}
		size, ok := fields["size"].(float64)
		if !ok || size < 0 {
			return nil, fmt.Errorf("invalid size for %q", path)
		}
		var mtime int64
		switch value := fields["mtime"].(type) {
		case float64:
			mtime = int64(value)
			if value != float64(mtime) {
				return nil, fmt.Errorf("invalid mtime for %q", path)
			}
		case string:
			legacyTime, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return nil, fmt.Errorf("invalid mtime for %q", path)
			}
			mtime = legacyTime.Unix()
		default:
			return nil, fmt.Errorf("invalid mtime for %q", path)
		}
		digest, ok := fields["sha256"].(string)
		if !ok || len(digest) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid SHA-256 for %q", path)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("invalid SHA-256 for %q", path)
		}
		files = append(files, backupFileRecord{Path: path, Size: int64(size), ModTime: mtime, SHA256: digest})
	}
	return files, nil
}

func validBackupArchivePath(name string) bool {
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
	return name != "" && clean == name && clean != "." && !strings.HasPrefix(clean, "../") && !strings.HasPrefix(clean, "/")
}

func encodeBackupFiles(manifest map[string]interface{}, files []backupFileRecord) ([]byte, error) {
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if err := addBackupFileToTar(tw, "manifest.json", manifestBytes); err != nil {
		return nil, err
	}
	for _, file := range files {
		if err := addBackupFileRecordToTar(tw, file); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("close gzip writer: %w", err)
	}
	return buf.Bytes(), nil
}

func addBackupFileRecordToTar(tw *tar.Writer, file backupFileRecord) error {
	hdr := &tar.Header{Name: file.Path, Mode: 0o600, Size: int64(len(file.data)), ModTime: time.Unix(file.ModTime, 0).UTC()}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write header %s: %w", file.Path, err)
	}
	if _, err := tw.Write(file.data); err != nil {
		return fmt.Errorf("write content %s: %w", file.Path, err)
	}
	return nil
}

// readBackupArchiveFiles reads regular files from a tar.gz while excluding
// manifest.json, retaining their archive paths for integrity verification.
func readBackupArchiveFiles(archiveBytes []byte) ([]backupFileRecord, error) {
	gr, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = gr.Close() }()
	tr := tar.NewReader(gr)
	var files []backupFileRecord
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Name == "manifest.json" {
			continue
		}
		name := filepath.ToSlash(hdr.Name)
		if !validBackupArchivePath(name) {
			return nil, fmt.Errorf("invalid archive file path %q", hdr.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return nil, fmt.Errorf("read archive file %q: %w", hdr.Name, err)
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("archive file %q size mismatch", hdr.Name)
		}
		digest := sha256.Sum256(data)
		files = append(files, backupFileRecord{Path: name, Size: hdr.Size, ModTime: hdr.ModTime.Unix(), SHA256: hex.EncodeToString(digest[:]), data: data})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func validateBackupManifestFiles(manifest map[string]interface{}, archiveFiles []backupFileRecord) error {
	listed, err := parseBackupFileManifest(manifest["files"])
	if err != nil {
		return err
	}
	if len(listed) != len(archiveFiles) {
		return fmt.Errorf("manifest lists %d files but archive contains %d", len(listed), len(archiveFiles))
	}
	actualByPath := make(map[string]backupFileRecord, len(archiveFiles))
	for _, file := range archiveFiles {
		actualByPath[file.Path] = file
	}
	for _, listedFile := range listed {
		actual, ok := actualByPath[listedFile.Path]
		if !ok || actual.Size != listedFile.Size || actual.SHA256 != listedFile.SHA256 || actual.ModTime != listedFile.ModTime {
			return fmt.Errorf("manifest file metadata mismatch for %q", listedFile.Path)
		}
	}
	return nil
}

// applyBackupDeletions removes incremental tombstones from an extracted tree.
// Each path is validated before joining to prevent archive metadata traversal.
func applyBackupDeletions(root string, value interface{}) error {
	entries, ok := value.([]interface{})
	if !ok {
		return errors.New("incremental deleted list is missing")
	}
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	for _, raw := range entries {
		name, ok := raw.(string)
		if !ok || !validBackupArchivePath(name) {
			return fmt.Errorf("invalid deleted path %q", raw)
		}
		target, err := backupTempPath(cleanRoot, name)
		if err != nil {
			return fmt.Errorf("invalid deleted path %q: %w", name, err)
		}
		if target == cleanRoot || !strings.HasPrefix(target, cleanRoot+string(os.PathSeparator)) {
			return fmt.Errorf("deleted path escapes restore directory: %q", name)
		}
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("delete restored path %q: %w", name, err)
		}
	}
	return nil
}

// backupTempPath maps an archive path to the prefixed filename used while
// files live below the application's cache temporary directory.
func backupTempPath(root, logicalPath string) (string, error) {
	if !validBackupArchivePath(logicalPath) {
		return "", fmt.Errorf("invalid backup path %q", logicalPath)
	}
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	cleanName := filepath.Clean(filepath.FromSlash(logicalPath))
	if cleanName == "." || cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(os.PathSeparator)) || filepath.IsAbs(cleanName) {
		return "", fmt.Errorf("backup path escapes temporary directory: %q", logicalPath)
	}
	target := filepath.Join(cleanRoot, filepath.Dir(cleanName), "ipgaze-"+filepath.Base(cleanName))
	if !strings.HasPrefix(target, cleanRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("backup path escapes temporary directory: %q", logicalPath)
	}
	return target, nil
}

// validateCombinedBackupLimits applies restore limits to all archives in an
// incremental restore as one logical expansion, including the base archive.
func validateCombinedBackupLimits(archives [][]byte, limits BackupRestoreLimits) error {
	var compressed, expanded int64
	files := 0
	for _, archive := range archives {
		if len(archive) == 0 || int64(len(archive)) > limits.MaxArchiveSize {
			return fmt.Errorf("archive size %d exceeds limit %d", len(archive), limits.MaxArchiveSize)
		}
		compressed += int64(len(archive))
		gr, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return fmt.Errorf("gzip open: %w", err)
		}
		tr := tar.NewReader(gr)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = gr.Close()
				return fmt.Errorf("tar read: %w", err)
			}
			if len(hdr.Name) > limits.MaxPathLength {
				_ = gr.Close()
				return fmt.Errorf("archive entry path length %d exceeds limit %d", len(hdr.Name), limits.MaxPathLength)
			}
			if hdr.Size < 0 || limits.MaxFileSize > 0 && hdr.Size > limits.MaxFileSize {
				_ = gr.Close()
				return fmt.Errorf("archive entry %q size %d exceeds limit %d", hdr.Name, hdr.Size, limits.MaxFileSize)
			}
			files++
			if files > limits.MaxFiles {
				_ = gr.Close()
				return fmt.Errorf("archive entry count exceeds limit %d", limits.MaxFiles)
			}
			if hdr.Size > 0 {
				if expanded > limits.MaxExpandedSize-hdr.Size {
					_ = gr.Close()
					return fmt.Errorf("expanded archive size exceeds limit %d", limits.MaxExpandedSize)
				}
				expanded += hdr.Size
			}
		}
		if err := gr.Close(); err != nil {
			return fmt.Errorf("close gzip reader: %w", err)
		}
	}
	if limits.MaxRatio > 0 && compressed > 0 && float64(expanded)/float64(compressed) > float64(limits.MaxRatio) {
		return fmt.Errorf("archive compression ratio exceeds limit %d", limits.MaxRatio)
	}
	return nil
}

func addBackupFileToTar(tw *tar.Writer, name string, data []byte) error {
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write header %s: %w", name, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("write content %s: %w", name, err)
	}
	return nil
}

// extractBackupArchive extracts an in-memory tar.gz archive to destDir,
// guarding against path-traversal entries (zip-slip style attacks).
func extractBackupArchive(archiveBytes []byte, destDir string) (retErr error) {
	return extractBackupArchiveWithLimits(archiveBytes, destDir, defaultBackupRestoreLimits())
}

func extractBackupArchiveWithLimits(archiveBytes []byte, destDir string, limits BackupRestoreLimits) (retErr error) {
	if len(archiveBytes) == 0 || int64(len(archiveBytes)) > limits.MaxArchiveSize {
		return fmt.Errorf("archive size %d exceeds limit %d", len(archiveBytes), limits.MaxArchiveSize)
	}
	gr, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return fmt.Errorf("gzip open: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, gr.Close()) }()

	cleanDest := filepath.Clean(destDir)
	tr := tar.NewReader(gr)
	fileCount := 0
	var expandedSize int64
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return fmt.Errorf("tar read: %w", terr)
		}
		if len(hdr.Name) > limits.MaxPathLength {
			return fmt.Errorf("archive entry path length %d exceeds limit %d", len(hdr.Name), limits.MaxPathLength)
		}
		if hdr.Size < 0 || limits.MaxFileSize > 0 && hdr.Size > limits.MaxFileSize {
			return fmt.Errorf("archive entry %q size %d exceeds limit %d", hdr.Name, hdr.Size, limits.MaxFileSize)
		}
		fileCount++
		if fileCount > limits.MaxFiles {
			return fmt.Errorf("archive entry count exceeds limit %d", limits.MaxFiles)
		}
		if hdr.Size > 0 {
			if expandedSize > limits.MaxExpandedSize-hdr.Size {
				return fmt.Errorf("expanded archive size exceeds limit %d", limits.MaxExpandedSize)
			}
			expandedSize += hdr.Size
			if limits.MaxRatio > 0 && float64(expandedSize)/float64(len(archiveBytes)) > float64(limits.MaxRatio) {
				return fmt.Errorf("archive compression ratio exceeds limit %d", limits.MaxRatio)
			}
		}
		cleanName := filepath.Clean(hdr.Name)
		if cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(os.PathSeparator)) || filepath.IsAbs(cleanName) {
			return fmt.Errorf("archive entry escapes destination: %s", hdr.Name)
		}
		target := filepath.Join(cleanDest, cleanName)
		if target != cleanDest && !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("archive entry escapes destination: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return fmt.Errorf("mkdir %s: %w", target, err)
			}
		case tar.TypeReg:
			target, err = backupTempPath(cleanDest, filepath.ToSlash(cleanName))
			if err != nil {
				return fmt.Errorf("map archive entry %q: %w", hdr.Name, err)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return fmt.Errorf("mkdir parent of %s: %w", target, err)
			}
			f, ferr := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if ferr != nil {
				return fmt.Errorf("create %s: %w", target, ferr)
			}
			if _, cerr := io.CopyN(f, tr, hdr.Size); cerr != nil {
				return errors.Join(fmt.Errorf("write %s: %w", target, cerr), f.Close())
			}
			if err := f.Close(); err != nil {
				return fmt.Errorf("close %s: %w", target, err)
			}
		default:
			// Skip symlinks, hardlinks, and other non-regular entries.
		}
	}
	return nil
}
