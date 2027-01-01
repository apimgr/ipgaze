// Package log provides a multi-file log manager per AI.md PART 11.
// Each log category writes to its own file with a configurable format,
// rotation policy and retention policy. All file writes are goroutine-safe.
package log

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// ConsoleMu serializes the startup banner with log lines written to the console.
var ConsoleMu sync.Mutex

// LogFileConfig configures a single log file.
type LogFileConfig struct {
	FileMode os.FileMode
	// Enabled controls whether this log file is written (true by default).
	Enabled bool `yaml:"enabled"`
	// Filename is the base file name (e.g. "access.log"). Resolved relative to logDir.
	Filename string `yaml:"filename"`
	// Format is the output format (varies by log type).
	Format string `yaml:"format"`
	// Custom is the custom format string when Format=="custom".
	Custom string `yaml:"custom"`
	// Rotate is the rotation policy: "daily", "weekly", "monthly", "NMB", combined.
	Rotate string `yaml:"rotate"`
	// Keep is the retention policy: none, a count, a duration, or forever.
	Keep string `yaml:"keep"`
}

// AuditLogConfig extends LogFileConfig with audit-specific options.
type AuditLogConfig struct {
	LogFileConfig    `yaml:",inline"`
	IncludeUserAgent bool `yaml:"include_user_agent"`
	IncludeClientIP  bool `yaml:"-"`
}

// AuditEvent is the canonical structured event written to audit.log per AI.md PART 11.
type AuditEvent struct {
	ID       string         `json:"id"`
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Source   string         `json:"source,omitempty"`
	Category string         `json:"category"`
	Severity string         `json:"severity"`
	Actor    AuditActor     `json:"actor"`
	Target   *AuditTarget   `json:"target,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	Result   string         `json:"result"`
	Prev     string         `json:"prev"`
	Reason   string         `json:"reason,omitempty"`
}

// AuditActor describes who performed the audited action.
type AuditActor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	UserID    string `json:"user_id,omitempty"`
	TokenHash string `json:"token_hash,omitempty"`
}

// AuditTarget describes what was acted upon.
type AuditTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// AccessEntry carries the fields of one HTTP request for access.log.
// The caller is responsible for sanitizing client-supplied values before
// handing them over; the writer sanitizes the assembled line as well.
type AccessEntry struct {
	IP         string
	Method     string
	Path       string
	Proto      string
	Status     int
	Bytes      int
	Referer    string
	UserAgent  string
	RequestID  string
	Query      string
	Latency    string
	LatencyMS  string
	FQDN       string
	TLSVersion string
	Country    string
	ASN        string
}

// writer is a thread-safe, self-rotating log file writer.
type writer struct {
	mu   sync.Mutex
	file *os.File
	// dir and filename locate the active file so it can be renamed on rotation.
	dir      string
	filename string
	// archiveDir separates retained history from active files.
	archiveDir string
	// format is the resolved output format for this file.
	format string
	custom string
	// size tracks the active file's byte count for size-based rotation.
	size int64
	// opened anchors the current rotation period.
	opened time.Time
	// rotate and keep are the parsed rotation and retention policies.
	rotate rotatePolicy
	keep   keepPolicy
	// compress gzips each archive immediately after rotation.
	compress     bool
	fileMode     os.FileMode
	lastLineHash string
	onRotate     func(string, string) error
}

// write appends line (with newline) to the file, rotating first when the
// configured policy is due. Empty lines are dropped so a formatting failure
// never produces a blank record.
func (w *writer) write(line string) bool {
	if w == nil {
		return false
	}
	line = sanitizeLine(line)
	if line == "" {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return false
	}

	now := time.Now()
	n := int64(len(line)) + 1
	if w.needsRotateLocked(now, n) {
		// A rotation failure must not silence logging: rotateLocked always
		// leaves a usable handle when it can, so the write still proceeds.
		_ = w.rotateLocked(now)
	}
	if w.file == nil {
		return false
	}
	written, err := fmt.Fprintln(w.file, line)
	if err == nil {
		w.size += int64(written)
		digest := sha256.Sum256([]byte(line))
		w.lastLineHash = fmt.Sprintf("%x", digest)
		return true
	}
	return false
}

// close closes the underlying file.
func (w *writer) close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.file.Close()
	w.file = nil
}

// replace atomically switches a writer to a newly opened configuration.
func (w *writer) replace(next *writer) {
	if w == nil || next == nil {
		return
	}
	w.mu.Lock()
	oldFile := w.file
	w.file = next.file
	next.file = nil
	w.dir = next.dir
	w.filename = next.filename
	w.archiveDir = next.archiveDir
	w.format = next.format
	w.size = next.size
	w.opened = next.opened
	w.rotate = next.rotate
	w.keep = next.keep
	w.compress = next.compress
	w.lastLineHash = next.lastLineHash
	w.onRotate = next.onRotate
	if oldFile != nil {
		_ = oldFile.Close()
	}
	w.mu.Unlock()
}

// Manager writes to multiple per-category log files.
// A nil *Manager is safe to use — all writes become no-ops.
type Manager struct {
	logDir string
	// program is the process name used in syslog and CEF records.
	program string
	// vendorName is the product vendor recorded in OCSF metadata and CEF headers.
	vendorName string
	// version is the product version used in CEF records.
	version               string
	access                *writer
	server                *writer
	errLog                *writer
	app                   *writer
	auth                  *writer
	audit                 *writer
	security              *writer
	debug                 *writer
	protocols             map[string]*writer
	remoteMu              sync.RWMutex
	remote                *remoteDelivery
	includeRemoteDebug    bool
	includeAuditUserAgent bool
	includeAuditClientIP  bool
	auditChainMu          sync.Mutex
	auditHash             string
	pendingAuditChain     *auditChainBreak
}

// openWriter opens (or creates) a log file in logDir and returns a
// thread-safe, self-rotating writer. Returns a silent no-op writer when the
// log file is disabled or unnamed.
func openWriter(logDir string, cfg LogFileConfig, defaultFormat string, compress bool) (*writer, error) {
	w := &writer{format: resolveFormat(cfg.Format, defaultFormat), custom: cfg.Custom}
	if !cfg.Enabled || logDir == "" || cfg.Filename == "" {
		return w, nil
	}
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		return nil, fmt.Errorf("log: mkdir %s: %w", logDir, err)
	}
	path := filepath.Join(logDir, cfg.Filename)
	if err := rejectSymlinkLogPath(path); err != nil {
		return nil, err
	}
	// O_APPEND + O_CREATE is the only safe combination for append-only logs.
	fileMode := cfg.FileMode
	if fileMode == 0 {
		fileMode = 0o640
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, fileMode)
	if err != nil {
		return nil, fmt.Errorf("log: open %s: %w", path, err)
	}
	if err := f.Chmod(fileMode); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("log: secure %s: %w", path, err)
	}
	w.file = f
	w.dir = logDir
	w.filename = cfg.Filename
	w.archiveDir = filepath.Join(logDir, "old")
	w.rotate = parseRotate(cfg.Rotate)
	w.keep = parseKeep(cfg.Keep)
	w.compress = compress
	w.fileMode = fileMode
	w.size = fileSize(f)
	// Anchor the rotation period to the file's own mtime so a restart does not
	// reset a period that already rolled over while the process was down.
	w.opened = time.Now()
	if info, statErr := f.Stat(); statErr == nil && w.size > 0 {
		w.opened = info.ModTime()
	}
	return w, nil
}

func rejectSymlinkLogPath(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("log: inspect %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("log: refusing symlink log path %s", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("log: refusing non-regular log path %s", path)
	}
	return nil
}

// LoggerConfig holds per-file config for all log types.
type LoggerConfig struct {
	Level string
	// Compress applies gzip compression to all rotated log files.
	Compress bool
	// Program is the process name recorded in syslog and CEF lines.
	Program string
	// VendorName is the product vendor recorded in OCSF metadata and CEF headers.
	VendorName string
	// Version is the product version recorded in CEF lines.
	Version   string
	Access    LogFileConfig
	Server    LogFileConfig
	Error     LogFileConfig
	App       LogFileConfig
	Auth      LogFileConfig
	Audit     AuditLogConfig
	Security  LogFileConfig
	Debug     LogFileConfig
	Protocols map[string]map[string]LogFileConfig
	Remote    RemoteConfig
}

// DefaultConfig returns a LoggerConfig with sane defaults per AI.md PART 11.
func DefaultConfig() LoggerConfig {
	return LoggerConfig{
		Level:      "warn",
		Compress:   true,
		Program:    "ipgaze",
		VendorName: "apimgr",
		Access: LogFileConfig{
			Enabled:  true,
			Filename: "access.log",
			Format:   "apache",
			Rotate:   "monthly",
			Keep:     "none",
		},
		Server: LogFileConfig{
			Enabled:  true,
			Filename: "server.log",
			Format:   "text",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Error: LogFileConfig{
			Enabled:  true,
			Filename: "error.log",
			Format:   "text",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		App: LogFileConfig{
			Enabled:  true,
			Filename: "app.log",
			Format:   "logfmt",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Auth: LogFileConfig{
			Enabled:  true,
			Filename: "auth.log",
			Format:   "syslog",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Audit: AuditLogConfig{
			LogFileConfig: LogFileConfig{
				Enabled:  true,
				Filename: "audit.log",
				Format:   "ocsf",
				Rotate:   "daily",
				Keep:     "none",
				FileMode: 0o600,
			},
			IncludeUserAgent: true,
		},
		Security: LogFileConfig{
			Enabled:  true,
			Filename: "security.log",
			Format:   "fail2ban",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Debug: LogFileConfig{
			Enabled:  false,
			Filename: "debug.log",
			Format:   "text",
			Rotate:   "weekly,50MB",
			Keep:     "none",
		},
		Protocols: map[string]map[string]LogFileConfig{
			"smtp": {
				"delivery": {Enabled: true, Filename: "maillog", Format: "text"},
			},
		},
	}
}

// NewManager opens all configured log files under logDir.
// logDir must be the resolved, absolute log directory path.
func NewManager(logDir string, cfg LoggerConfig) (*Manager, error) {
	program := cfg.Program
	if program == "" {
		program = "ipgaze"
	}
	vendorName := cfg.VendorName
	if vendorName == "" {
		vendorName = "apimgr"
	}
	m := &Manager{
		logDir: logDir, program: program, version: cfg.Version,
		vendorName:         vendorName,
		includeRemoteDebug: cfg.Remote.IncludeDebug, includeAuditUserAgent: cfg.Audit.IncludeUserAgent,
		includeAuditClientIP: cfg.Audit.IncludeClientIP,
	}
	auditFormat := resolveFormat(cfg.Audit.Format, "ocsf")
	if auditFormat != "ocsf" && auditFormat != "cef" {
		return nil, fmt.Errorf("log: unsupported audit format %q", auditFormat)
	}
	cfg.Audit.Format = auditFormat
	var err error

	if m.access, err = openWriter(logDir, cfg.Access, "apache", cfg.Compress); err != nil {
		return nil, err
	}
	if m.server, err = openWriter(logDir, cfg.Server, "text", cfg.Compress); err != nil {
		return nil, err
	}
	if m.errLog, err = openWriter(logDir, cfg.Error, "text", cfg.Compress); err != nil {
		return nil, err
	}
	if m.app, err = openWriter(logDir, cfg.App, "logfmt", cfg.Compress); err != nil {
		return nil, err
	}
	if m.auth, err = openWriter(logDir, cfg.Auth, "syslog", cfg.Compress); err != nil {
		return nil, err
	}
	if m.audit, err = openWriter(logDir, cfg.Audit.LogFileConfig, "ocsf", cfg.Compress); err != nil {
		return nil, err
	}
	if m.audit.file != nil {
		m.audit.archiveDir = filepath.Join(logDir, "audit")
		m.auditHash, m.audit.lastLineHash, err = loadAuditChain(logDir, cfg.Audit.Filename)
		if err != nil {
			return nil, err
		}
		m.audit.onRotate = m.auditRotationHandler()
		if brokenLine, reason := verifyAuditChainStatus(logDir, filepath.Join(logDir, cfg.Audit.Filename), cfg.Audit.Filename, ""); brokenLine > 0 {
			if markAuditChainBrokenOnce(logDir, cfg.Audit.Filename, brokenLine) {
				m.WriteAudit(AuditEvent{
					Event: "security.audit_chain_broken", Category: "security", Severity: "critical", Result: "failure",
					Actor:   AuditActor{Type: "system"},
					Details: map[string]any{"filename": cfg.Audit.Filename, "line": brokenLine}, Reason: reason,
				})
			}
		} else {
			_ = os.Remove(auditChainMarkerPath(logDir, cfg.Audit.Filename))
		}
	}
	if m.security, err = openWriter(logDir, cfg.Security, "fail2ban", cfg.Compress); err != nil {
		return nil, err
	}
	if m.debug, err = openWriter(logDir, cfg.Debug, "text", cfg.Compress); err != nil {
		return nil, err
	}
	m.protocols = make(map[string]*writer)
	usedFiles := map[string]struct{}{}
	for _, file := range []LogFileConfig{cfg.Access, cfg.Server, cfg.Error, cfg.App, cfg.Auth, cfg.Audit.LogFileConfig, cfg.Security, cfg.Debug} {
		if file.Enabled && file.Filename != "" {
			usedFiles[filepath.Clean(file.Filename)] = struct{}{}
		}
	}
	for service, streams := range cfg.Protocols {
		for stream, protocolCfg := range streams {
			key := service + "." + stream
			if service != "smtp" || stream != "delivery" {
				m.Close()
				return nil, fmt.Errorf("log: unsupported protocol stream %s", key)
			}
			if !validProtocolLogName(protocolCfg.Filename) {
				m.Close()
				return nil, fmt.Errorf("log: invalid protocol filename for %s", key)
			}
			filename := filepath.Clean(protocolCfg.Filename)
			if _, duplicate := usedFiles[filename]; duplicate {
				m.Close()
				return nil, fmt.Errorf("log: duplicate protocol filename for %s", key)
			}
			usedFiles[filename] = struct{}{}
			if protocolCfg.Format != "text" && protocolCfg.Format != "json" {
				m.Close()
				return nil, fmt.Errorf("log: unsupported protocol format for %s", key)
			}
			protocolWriter, openErr := openWriter(logDir, protocolCfg, "text", cfg.Compress)
			if openErr != nil {
				m.Close()
				return nil, openErr
			}
			m.protocols[key] = protocolWriter
		}
	}
	m.remote = newRemoteDelivery(cfg.Remote)
	return m, nil
}

func validProtocolLogName(filename string) bool {
	if filename == "" || filename == "." || filename == ".." || filepath.Base(filename) != filename || strings.ContainsAny(filename, `/\\`) {
		return false
	}
	for _, char := range filename {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

// Close flushes and closes all open log files.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.access.close()
	m.server.close()
	m.errLog.close()
	m.app.close()
	m.auth.close()
	m.audit.close()
	m.security.close()
	m.debug.close()
	for _, w := range m.protocols {
		w.close()
	}
	m.remoteMu.Lock()
	remote := m.remote
	m.remote = nil
	m.remoteMu.Unlock()
	if remote != nil {
		remote.close()
	}
}

// Reconfigure opens the replacement log files before switching any active
// writer, then atomically changes each writer without replacing the manager
// pointer held by request middleware.
func (m *Manager) Reconfigure(cfg LoggerConfig) error {
	if m == nil {
		return nil
	}
	replacement, err := NewManager(m.logDir, cfg)
	if err != nil {
		return err
	}
	m.access.replace(replacement.access)
	m.server.replace(replacement.server)
	m.errLog.replace(replacement.errLog)
	m.app.replace(replacement.app)
	m.auth.replace(replacement.auth)
	m.audit.replace(replacement.audit)
	m.audit.mu.Lock()
	m.audit.onRotate = m.auditRotationHandler()
	m.audit.mu.Unlock()
	m.security.replace(replacement.security)
	m.debug.replace(replacement.debug)
	for key, oldWriter := range m.protocols {
		if next, exists := replacement.protocols[key]; exists {
			oldWriter.replace(next)
			delete(replacement.protocols, key)
		} else {
			oldWriter.close()
		}
	}
	m.protocols = replacement.protocols
	replacement.protocols = nil
	m.remoteMu.Lock()
	oldRemote := m.remote
	m.remote = replacement.remote
	replacement.remote = nil
	m.includeRemoteDebug = cfg.Remote.IncludeDebug
	m.includeAuditUserAgent = cfg.Audit.IncludeUserAgent
	m.includeAuditClientIP = cfg.Audit.IncludeClientIP
	m.remoteMu.Unlock()
	if oldRemote != nil {
		oldRemote.close()
	}
	replacement.Close()
	return nil
}

// Rotate rotates every log file whose policy is due and prunes archives that
// fall outside its retention policy. This is the entry point for the
// scheduler's log_rotation task; rotation also happens lazily on write, so
// calling this on an idle server only enforces retention.
// Returns the first error encountered; remaining files are still processed.
func (m *Manager) Rotate() error {
	if m == nil {
		return nil
	}
	now := time.Now()
	var firstErr error
	for _, w := range []*writer{m.access, m.server, m.errLog, m.app, m.auth, m.security, m.debug} {
		if err := w.rotateIfDue(now); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, w := range m.protocols {
		if err := w.rotateIfDue(now); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	m.auditChainMu.Lock()
	if err := m.audit.rotateIfDue(now); err != nil && firstErr == nil {
		firstErr = err
	}
	m.flushPendingAuditChainLocked()
	m.auditChainMu.Unlock()
	return firstErr
}

// WriteSMTPDelivery records a redacted outcome for one outbound SMTP delivery.
func (m *Manager) WriteSMTPDelivery(success bool, recipientCount int, stage string) {
	if m == nil {
		return
	}
	w := m.protocols["smtp.delivery"]
	if w == nil {
		return
	}
	outcome := "success"
	if !success {
		outcome = "failure"
	}
	if recipientCount < 0 {
		recipientCount = 0
	}
	switch stage {
	case "", "autodetect", "connection_test", "dial", "ehlo", "starttls", "auth", "mail_from", "recipient", "data", "write", "delivery", "quit":
	default:
		stage = "delivery"
	}
	if w.format == "json" {
		w.write(jsonLine(map[string]any{
			"time": time.Now().UTC().Format(time.RFC3339Nano), "service": "smtp",
			"stream": "delivery", "outcome": outcome, "recipients": recipientCount,
			"stage": stage,
		}))
		return
	}
	line := fmt.Sprintf("%s smtp delivery outcome=%s recipients=%d", time.Now().UTC().Format(time.RFC3339Nano), outcome, recipientCount)
	if stage != "" {
		line += " stage=" + stage
	}
	w.write(line)
}

// WriteAccess writes one pre-formatted line to access.log after removing
// control characters that could break the one-event-per-line contract.
// Callers that have the individual request fields should use WriteAccessRequest
// so the operator's configured format is honoured.
func (m *Manager) WriteAccess(line string) {
	if m == nil {
		return
	}
	line = sanitizeLine(line)
	m.access.write(line)
	m.publishRemote("access", "info", line)
}

// WriteAccessRequest writes one request to access.log in the configured
// format: apache (Combined, default), nginx (Common) or json.
func (m *Manager) WriteAccessRequest(e AccessEntry) {
	if m == nil || m.access == nil {
		return
	}
	if e.Referer == "" {
		e.Referer = "-"
	}
	if e.UserAgent == "" {
		e.UserAgent = "-"
	}
	now := time.Now()
	remoteLine := jsonLine(map[string]any{
		"time": now.UTC().Format(time.RFC3339Nano), "ip": e.IP, "method": e.Method,
		"path": e.Path, "status": e.Status, "size": e.Bytes, "ua": e.UserAgent,
		"request_id": e.RequestID,
	})
	switch m.access.format {
	case "nginx":
		m.access.write(nginxAccessLine(now, e))
	case "json":
		m.access.write(jsonAccessLine(now, e))
	case "custom":
		m.access.write(sanitizeLine(customAccessLine(now, m.access.custom, e)))
	default:
		m.access.write(apacheAccessLine(now, e))
	}
	m.publishRemote("access", "info", remoteLine)
}

// WriteServer writes one application event to server.log as text or json.
func (m *Manager) WriteServer(level, message string) {
	if m == nil {
		return
	}
	m.writeLeveled(m.server, level, message)
	m.publishRemote("server", level, textLine(time.Now(), level, message))
}

// WriteError writes one error event to error.log as text or json.
func (m *Manager) WriteError(level, message string) {
	if m == nil {
		return
	}
	m.writeLeveled(m.errLog, level, message)
	m.publishRemote("error", level, textLine(time.Now(), level, message))
}

// WriteDebug writes one debug event to debug.log as text or json.
// No-op when the debug log file is not enabled.
func (m *Manager) WriteDebug(message string) {
	if m == nil {
		return
	}
	m.writeLeveled(m.debug, "DEBUG", message)
	m.publishRemoteDebug(textLine(time.Now(), "DEBUG", message))
}

// writeLeveled renders a level+message record in w's text or json format.
func (m *Manager) writeLeveled(w *writer, level, message string) {
	if w == nil {
		return
	}
	now := time.Now()
	if w.format == "json" {
		w.write(jsonLine(map[string]any{
			"time":  now.UTC().Format(time.RFC3339),
			"level": level,
			"msg":   message,
		}))
		return
	}
	w.write(textLine(now, level, message))
}

// WriteApp writes one general application event to app.log in logfmt or json.
// The kvpairs slice must be alternating key, value strings.
// Example: WriteApp("INFO", "user created", "id", "abc123", "ip", "1.2.3.4")
func (m *Manager) WriteApp(level, msg string, kvpairs ...string) {
	if m == nil || m.app == nil {
		return
	}
	now := time.Now()
	if m.app.format == "json" {
		fields := kvMap(kvpairs)
		fields["time"] = now.UTC().Format(time.RFC3339)
		fields["level"] = level
		fields["msg"] = msg
		line := jsonLine(fields)
		m.app.write(line)
		m.publishRemote("server", level, line)
		return
	}
	line := logfmtLine(now, level, msg, kvpairs)
	m.app.write(line)
	m.publishRemote("server", level, line)
}

// WriteAuth writes one authentication event to auth.log in syslog (RFC 3164)
// or json format. The kvpairs slice must be alternating key, value strings.
// Example: WriteAuth("ipgaze", 1234, "user", "bob", "result", "fail", "reason", "invalid_token")
func (m *Manager) WriteAuth(program string, pid int, kvpairs ...string) {
	if m == nil || m.auth == nil {
		return
	}
	if program == "" {
		program = m.program
	}
	now := time.Now()
	if m.auth.format == "json" {
		fields := kvMap(kvpairs)
		fields["time"] = now.UTC().Format(time.RFC3339)
		fields["program"] = program
		fields["pid"] = pid
		line := jsonLine(fields)
		m.auth.write(line)
		m.publishRemote("security", "info", line)
		return
	}
	line := syslog3164Line(now, hostname(), program, pid, "auth: "+kvJoin(kvpairs))
	m.auth.write(line)
	m.publishRemote("security", "info", line)
}

// WriteAuthFailure records a failed authentication attempt in auth.log.
// reason must be a stable machine code, never a free-form message, so
// Fail2ban and SIEM parsers stay stable (AI.md PART 11).
func (m *Manager) WriteAuthFailure(ip, endpoint, reason string) {
	if m == nil {
		return
	}
	m.WriteAuth("", os.Getpid(), "ip", ip, "endpoint", endpoint, "result", "fail", "reason", reason)
}

// WriteAudit writes one configured OCSF JSON or CEF event to audit.log.
// The event ID should be a ULID; Time is set to UTC now if empty.
func (m *Manager) WriteAudit(evt AuditEvent) {
	if m == nil {
		return
	}
	m.auditChainMu.Lock()
	defer m.auditChainMu.Unlock()
	m.writeAuditLocked(evt)
	m.flushPendingAuditChainLocked()
}

// WriteAuditIfAbsent appends evt only when no retained audit line already has
// the event code and unique detail value. It protects crash-retried durable
// workflows from duplicating an event after a successful append.
func (m *Manager) WriteAuditIfAbsent(evt AuditEvent, detailKey, detailValue string) (bool, error) {
	if m == nil || m.audit == nil || detailKey == "" || detailValue == "" {
		return false, fmt.Errorf("audit writer or unique detail is unavailable")
	}
	m.auditChainMu.Lock()
	defer m.auditChainMu.Unlock()
	found, err := m.auditEventExistsLocked(evt.Event, detailKey, detailValue)
	if err != nil {
		return false, err
	}
	if found {
		return false, nil
	}
	if m.audit.file == nil {
		return false, fmt.Errorf("audit writer is unavailable")
	}
	m.writeAuditLocked(evt)
	m.flushPendingAuditChainLocked()
	return true, nil
}

func (m *Manager) auditEventExistsLocked(eventCode, detailKey, detailValue string) (bool, error) {
	m.audit.mu.Lock()
	activePath := filepath.Join(m.audit.dir, m.audit.filename)
	archiveDir := m.audit.archiveDir
	m.audit.mu.Unlock()
	paths := []string{activePath}
	entries, err := os.ReadDir(archiveDir)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		paths = append(paths, filepath.Join(archiveDir, entry.Name()))
	}
	for _, path := range paths {
		if path == "" || path == "." {
			continue
		}
		found, err := auditFileContains(path, eventCode, detailKey, detailValue)
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

func auditFileContains(path, eventCode, detailKey, detailValue string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("audit history path %s is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	var reader io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		compressed, err := gzip.NewReader(file)
		if err != nil {
			return false, err
		}
		defer func() { _ = compressed.Close() }()
		reader = compressed
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	eventNeedle := []byte(eventCode)
	detailNeedle := []byte(detailValue)
	for scanner.Scan() {
		line := scanner.Bytes()
		if bytes.Contains(line, eventNeedle) && bytes.Contains(line, detailNeedle) && (bytes.Contains(line, []byte(detailKey)) || bytes.Contains(line, []byte("episodeId"))) {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	return false, nil
}

func (m *Manager) writeAuditLocked(evt AuditEvent) {
	if evt.Actor.Type == "" {
		evt.Actor.Type = "system"
	}
	m.remoteMu.RLock()
	includeUserAgent := m.includeAuditUserAgent
	m.remoteMu.RUnlock()
	if !includeUserAgent || evt.Actor.Type == "system" {
		evt.Actor.UserAgent = ""
	} else {
		evt.Actor.UserAgent = sanitizeAuditUserAgent(evt.Actor.UserAgent)
	}
	m.remoteMu.RLock()
	includeClientIP := m.includeAuditClientIP
	m.remoteMu.RUnlock()
	if !includeClientIP {
		evt.Actor.IP = ""
	}
	if evt.ID == "" {
		evt.ID = NewAuditID()
	}
	if evt.Time == "" {
		evt.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if evt.Prev == "" {
		evt.Prev = m.auditHash
	}
	line := m.formatAuditEvent(evt)
	if line == "" {
		return
	}
	if m.audit.write(line) {
		digest := sha256.Sum256([]byte(line))
		m.auditHash = fmt.Sprintf("%x", digest)
	}
	m.publishRemote("audit", evt.Severity, line)
}

// WriteRequestAudit records an audit event that originated from a request.
// The manager applies the configured user-agent policy and normalization.
func (m *Manager) WriteRequestAudit(evt AuditEvent, userAgent string) {
	if m == nil {
		return
	}
	evt.Actor.UserAgent = userAgent
	m.WriteAudit(evt)
}

func sanitizeAuditUserAgent(value string) string {
	value = strings.ToValidUTF8(value, "")
	var sanitized strings.Builder
	for _, character := range value {
		if unicode.IsControl(character) {
			continue
		}
		if sanitized.Len()+utf8.RuneLen(character) > 256 {
			break
		}
		sanitized.WriteRune(character)
	}
	return sanitized.String()
}

func (m *Manager) flushPendingAuditChainLocked() {
	pending := m.pendingAuditChain
	if pending == nil {
		return
	}
	m.pendingAuditChain = nil
	m.writeAuditLocked(AuditEvent{
		Event: "security.audit_chain_broken", Category: "security", Severity: "critical", Result: "failure",
		Actor:   AuditActor{Type: "system"},
		Details: map[string]any{"filename": pending.filename, "line": pending.line}, Reason: pending.reason,
	})
}

func (m *Manager) auditRotationHandler() func(string, string) error {
	return func(archivePath, lastHash string) error {
		archiveName := filepath.Base(archivePath)
		if m.audit.compress {
			archiveName += ".gz"
		}
		if line, reason := verifyAuditChainStatus(m.logDir, archivePath, m.audit.filename, lastHash); line > 0 {
			if markAuditChainBrokenOnce(m.logDir, m.audit.filename, line) {
				m.pendingAuditChain = &auditChainBreak{filename: archiveName, line: line, reason: reason}
			}
		}
		return writeAuditAnchor(m.logDir, m.audit.filename, lastHash)
	}
}

// WriteAuditEvent is a convenience wrapper that fills required fields.
func (m *Manager) WriteAuditEvent(id, event, category, severity, result, ip string, details map[string]any) {
	if m == nil {
		return
	}
	if severity == "warning" {
		severity = "warn"
	}
	if !isAuditULID(id) {
		id = ""
	}
	actor := AuditActor{Type: "system"}
	source := ""
	if ip != "" {
		actor = AuditActor{Type: "operator", IP: ip}
		source = "cli"
	}
	m.WriteAudit(AuditEvent{
		ID:       id,
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		Event:    event,
		Source:   source,
		Category: category,
		Severity: severity,
		Actor:    actor,
		Details:  details,
		Result:   result,
	})
}

// WriteAnonymousAuditEvent records an unauthenticated web request with its
// client address and the required anonymous actor classification.
func (m *Manager) WriteAnonymousAuditEvent(event, category, severity, result, ip string, details map[string]any) {
	if severity == "warning" {
		severity = "warn"
	}
	m.WriteAudit(AuditEvent{
		Event: event, Source: "web", Category: category, Severity: severity,
		Actor: AuditActor{Type: "anonymous", IP: ip}, Details: details, Result: result,
	})
}

// WriteAnonymousRequestAuditEvent records an anonymous request event with its
// client address and request user agent under the configured audit policy.
func (m *Manager) WriteAnonymousRequestAuditEvent(event, category, severity, result, ip, userAgent string, details map[string]any) {
	if severity == "warning" {
		severity = "warn"
	}
	m.WriteRequestAudit(AuditEvent{
		Event: event, Source: "web", Category: category, Severity: severity,
		Actor: AuditActor{Type: "anonymous", IP: ip}, Details: details, Result: result,
	}, userAgent)
}

// WriteOwnerAuditEvent records an operator initiated event on behalf of an
// owner, keeping the owner ID in actor.id rather than using it as event ID.
func (m *Manager) WriteOwnerAuditEvent(ownerID, event, category, severity, result string, details map[string]any) {
	if severity == "warning" {
		severity = "warn"
	}
	m.WriteAudit(AuditEvent{
		Event: event, Category: category, Severity: severity,
		Actor:  AuditActor{Type: "owner", ID: ownerID},
		Source: "cli", Details: details, Result: result,
	})
}

func isAuditULID(id string) bool {
	if len(id) != 26 {
		return false
	}
	for _, char := range id {
		if !strings.ContainsRune(crockford, char) {
			return false
		}
	}
	return true
}

// WriteSecurity writes one security event to security.log in the configured
// format: fail2ban (default), syslog (RFC 5424), cef, json or text.
// message must be a short, stable phrase — Fail2ban filters match on it.
func (m *Manager) WriteSecurity(message, ip string) {
	if m == nil {
		return
	}
	now := time.Now()
	if m.security != nil {
		switch m.security.format {
		case "syslog":
			m.security.write(syslog5424Line(now, hostname(), m.program, os.Getpid(),
				"security: "+message+" from "+ip))
		case "cef":
			m.security.write(cefLine("CasjaysDev", m.program, m.version, "security", message, 5, "src="+ip))
		case "json":
			m.security.write(jsonLine(map[string]any{
				"time":  now.UTC().Format(time.RFC3339),
				"level": "SECURITY",
				"msg":   message,
				"ip":    ip,
			}))
		case "text":
			m.security.write(textLine(now, "SECURITY", message+" from "+ip))
		default:
			m.security.write(fmt.Sprintf("%s [security] %s from %s", now.Format(time.RFC3339), message, ip))
		}
	}
	m.publishRemote("security", "warn", jsonLine(map[string]any{"time": now.UTC().Format(time.RFC3339Nano), "level": "SECURITY", "msg": message, "ip": ip}))
}

// LokiDeliveryStatus reports local queue and delivery state without exposing destination details.
func (m *Manager) LokiDeliveryStatus() LokiDeliveryStatus {
	if m == nil {
		return LokiDeliveryStatus{State: "disabled"}
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return m.remote.lokiStatus()
}

func (m *Manager) publishRemote(category, level, line string) {
	if m == nil {
		return
	}
	m.remoteMu.RLock()
	remote := m.remote
	m.remoteMu.RUnlock()
	remote.publish(category, level, line)
}

func (m *Manager) publishRemoteDebug(line string) {
	if m == nil {
		return
	}
	m.remoteMu.RLock()
	remote, enabled := m.remote, m.includeRemoteDebug
	m.remoteMu.RUnlock()
	remote.publishDebug(line, enabled)
}

// hostname returns the local hostname, or "localhost" when unavailable.
func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "localhost"
	}
	return h
}
