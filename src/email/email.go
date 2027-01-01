package email

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	emailtemplates "github.com/apimgr/ipgaze/src/server/template/email"
)

var defaultTemplateFS fs.FS = emailtemplates.FS

// SMTPConfig holds SMTP configuration per AI.md PART 17.
type SMTPConfig struct {
	Enabled  bool
	Host     string
	Port     int
	Username string
	Password string
	From     string
	FQDN     string
	// FromName is the optional display name for the From header
	// (maps to notifications.email.from.name / SMTP_FROM_NAME, AI.md PART 17).
	FromName string
	// TLS mode: auto | starttls | tls | none. Default: auto.
	TLS string
}

// EmailManager handles email sending per AI.md PART 17.
type EmailManager struct {
	config           SMTPConfig
	mu               sync.RWMutex
	configDir        string
	templateGlobals  map[string]string
	deliveryRecorder func(success bool, recipientCount int, stage string)
}

// Message represents an email message.
type Message struct {
	To            []string
	ReplyTo       string
	Subject       string
	Body          string
	HTML          bool
	PlainTextOnly bool
	Attachments   []Attachment
}

// Attachment is a MIME file attachment included with a direct email.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Template represents a named email template per AI.md PART 17.
// Templates use simple {variable} syntax. First line is "Subject: ...",
// then "---" separator, then the plain-text body.
type Template struct {
	Name    string
	Subject string
	Body    string
}

// NewEmailManager creates a new email manager.
// configDir is the application config directory for template overrides.
func NewEmailManager(cfg SMTPConfig, configDir string) *EmailManager {
	return &EmailManager{
		config:          cfg,
		configDir:       configDir,
		templateGlobals: make(map[string]string),
	}
}

// SetTemplateGlobals updates values available to every rendered template.
func (m *EmailManager) SetTemplateGlobals(vars map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, value := range vars {
		m.templateGlobals[key] = value
	}
}

// SetTemplateGlobal updates one value available to every rendered template.
func (m *EmailManager) SetTemplateGlobal(key, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.templateGlobals[key] = value
}

// SetDeliveryRecorder installs a redacted protocol-outcome callback. The
// callback receives no recipient, message, host, or credential values.
func (m *EmailManager) SetDeliveryRecorder(recorder func(success bool, recipientCount int, stage string)) {
	m.mu.Lock()
	m.deliveryRecorder = recorder
	m.mu.Unlock()
}

func (m *EmailManager) recordDelivery(success bool, recipientCount int, stage string) {
	m.mu.RLock()
	recorder := m.deliveryRecorder
	m.mu.RUnlock()
	if recorder != nil {
		recorder(success, recipientCount, stage)
	}
}

func (m *EmailManager) templateVars(vars map[string]string) map[string]string {
	now := time.Now().UTC()
	merged := map[string]string{
		"timestamp": now.Format(time.RFC3339),
		"year":      strconv.Itoa(now.Year()),
	}
	for key, value := range vars {
		merged[key] = value
	}
	m.mu.RLock()
	for key, value := range m.templateGlobals {
		merged[key] = value
	}
	m.mu.RUnlock()
	return merged
}

// IsEnabled returns true if SMTP is configured and email is active.
func (m *EmailManager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config.Enabled && m.config.Host != ""
}

// UpdateSMTPConfig replaces the live transport configuration after a successful
// or failed SMTP probe during config reload.
func (m *EmailManager) UpdateSMTPConfig(cfg SMTPConfig) {
	m.mu.Lock()
	m.config = cfg
	m.mu.Unlock()
}

func (m *EmailManager) smtpConfig() SMTPConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// Send delivers an email synchronously so transport failures reach the caller.
func (m *EmailManager) Send(msg *Message) error {
	return m.SendDirect(msg)
}

// SendDirect sends an email immediately as a multipart MIME message (HTML + plain text).
// TLS handling follows the four modes defined in AI.md PART 17. SMTP transport
// setup is shared with the startup connection probe so both use the same TLS
// verification and EHLO policy.
func (m *EmailManager) SendDirect(msg *Message) error {
	cfg := m.smtpConfig()
	if !cfg.Enabled || cfg.Host == "" {
		return fmt.Errorf("email not configured")
	}

	// The envelope sender (client.Mail) uses the bare address; the From
	// header may carry a display name when configured (AI.md PART 17).
	headerFrom, err := formatFromHeader(cfg.From, cfg.FromName)
	if err != nil {
		return err
	}
	if strings.ContainsAny(msg.ReplyTo, "\r\n") {
		return fmt.Errorf("email: invalid reply-to address")
	}
	if msg.ReplyTo != "" {
		parsed, err := mail.ParseAddress(msg.ReplyTo)
		if err != nil || parsed.Address != msg.ReplyTo {
			return fmt.Errorf("email: invalid reply-to address")
		}
	}
	if len(msg.To) == 0 {
		return fmt.Errorf("email: at least one recipient is required")
	}
	for _, recipient := range msg.To {
		body, err := buildMultipartBodyWithAttachments(msg.Subject, msg.Body, headerFrom, []string{recipient}, msg.Attachments, msg.ReplyTo, cfg.FQDN)
		if err != nil {
			return fmt.Errorf("email: failed to build message body: %w", err)
		}
		if err := sendWithTLSMode(cfg, []string{recipient}, body); err != nil {
			m.recordDelivery(false, 1, smtpDeliveryFailureStage(err))
			return err
		}
		m.recordDelivery(true, 1, "")
	}
	return nil
}

func smtpDeliveryFailureStage(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "dial:"):
		return "dial"
	case strings.Contains(message, "starttls"):
		return "starttls"
	case strings.Contains(message, "ehlo:") || strings.Contains(message, "new client:"):
		return "ehlo"
	case strings.Contains(message, "auth:") || strings.Contains(message, "authentication"):
		return "auth"
	case strings.Contains(message, "mail from:"):
		return "mail_from"
	case strings.Contains(message, "rcpt to"):
		return "recipient"
	case strings.Contains(message, "data:"):
		return "data"
	case strings.Contains(message, "write:"):
		return "write"
	case strings.Contains(message, "quit:"):
		return "quit"
	default:
		return "delivery"
	}
}

func buildPlainTextBody(subject, plainText, from string, to []string, replyTo string, fqdn ...string) ([]byte, error) {
	if err := validateMessageHeaders(subject, plainText, from, to, replyTo); err != nil {
		return nil, err
	}
	fromAddress, _ := mail.ParseAddress(from)
	messageID, err := newMessageID(messageIDDomain(fromAddress.Address, fqdn))
	if err != nil {
		return nil, err
	}
	var message bytes.Buffer
	fmt.Fprintf(&message, "From: %s\r\n", fromAddress.String())
	fmt.Fprintf(&message, "To: %s\r\n", to[0])
	if replyTo != "" {
		fmt.Fprintf(&message, "Reply-To: %s\r\n", replyTo)
	}
	fmt.Fprintf(&message, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", subject))
	fmt.Fprintf(&message, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&message, "Message-ID: %s\r\n", messageID)
	fmt.Fprint(&message, "Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"plain-text-only\"\r\n\r\n")
	fmt.Fprint(&message, "--plain-text-only\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	writer := quotedprintable.NewWriter(&message)
	if _, err := writer.Write([]byte(plainText)); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	fmt.Fprint(&message, "\r\n--plain-text-only\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	writer = quotedprintable.NewWriter(&message)
	if _, err := writer.Write([]byte(plainToHTML(plainText))); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	fmt.Fprint(&message, "\r\n--plain-text-only--\r\n")
	return foldMessageHeaders(message.Bytes())
}

func validateMessageHeaders(subject, plainText, from string, to []string, replyTo string) error {
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("email: subject is required")
	}
	if strings.TrimSpace(plainText) == "" {
		return fmt.Errorf("email: plain-text body is required")
	}
	if strings.ContainsAny(subject+from+replyTo, "\r\n") {
		return fmt.Errorf("email: invalid header value")
	}
	fromAddress, err := mail.ParseAddress(from)
	if err != nil || fromAddress.Address == "" {
		return fmt.Errorf("email: invalid From address")
	}
	if len(to) != 1 {
		return fmt.Errorf("email: exactly one recipient is required per message")
	}
	if strings.ContainsAny(to[0], "\r\n") {
		return fmt.Errorf("email: invalid recipient address")
	}
	toAddress, err := mail.ParseAddress(to[0])
	if err != nil || toAddress.Address != to[0] {
		return fmt.Errorf("email: invalid recipient address")
	}
	if replyTo != "" {
		replyAddress, err := mail.ParseAddress(replyTo)
		if err != nil || replyAddress.Address != replyTo {
			return fmt.Errorf("email: invalid reply-to address")
		}
	}
	return nil
}

func formatFromHeader(from, name string) (string, error) {
	if strings.ContainsAny(from+name, "\r\n") {
		return "", fmt.Errorf("email: invalid From header")
	}
	address, err := mail.ParseAddress(from)
	if err != nil || address.Address != from {
		return "", fmt.Errorf("email: From must be an addr-spec")
	}
	return (&mail.Address{Name: name, Address: from}).String(), nil
}

func messageIDDomain(from string, fqdn []string) string {
	if len(fqdn) > 0 && strings.TrimSpace(fqdn[0]) != "" {
		return fqdn[0]
	}
	address, err := mail.ParseAddress(from)
	if err != nil {
		return ""
	}
	_, domain, _ := strings.Cut(address.Address, "@")
	return domain
}

func newMessageID(domain string) (string, error) {
	if domain == "" || strings.ContainsAny(domain, "<> \t\r\n/@") {
		return "", fmt.Errorf("email: application FQDN must be valid for Message-ID")
	}
	address, err := mail.ParseAddress("ipgaze@" + domain)
	if err != nil || address.Address != "ipgaze@"+domain {
		return "", fmt.Errorf("email: application FQDN must be valid for Message-ID")
	}
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return "", fmt.Errorf("email: generate Message-ID: %w", err)
	}
	return fmt.Sprintf("<%x@%s>", randomID, domain), nil
}

func foldMessageHeaders(message []byte) ([]byte, error) {
	separator := bytes.Index(message, []byte("\r\n\r\n"))
	if separator < 0 {
		return nil, fmt.Errorf("email: malformed message headers")
	}
	var folded bytes.Buffer
	for _, line := range bytes.Split(message[:separator], []byte("\r\n")) {
		for len(line) > 78 {
			cut := bytes.LastIndexByte(line[:79], ' ')
			if cut <= 0 {
				if len(line) > 998 {
					return nil, fmt.Errorf("email: header exceeds 998 octets")
				}
				break
			}
			folded.Write(line[:cut])
			folded.WriteString("\r\n ")
			line = line[cut+1:]
		}
		if len(line) > 998 {
			return nil, fmt.Errorf("email: header exceeds 998 octets")
		}
		folded.Write(line)
		folded.WriteString("\r\n")
	}
	folded.Write(message[separator+2:])
	return folded.Bytes(), nil
}

// sendWithTLSMode connects to the configured SMTP server and sends msg,
// branching on cfg.TLS per AI.md PART 17.
func sendWithTLSMode(cfg SMTPConfig, to []string, body []byte) error {
	client, err := openSMTPClient(cfg, 30*time.Second)
	if err != nil {
		return err
	}
	// smtp.Client.Close also closes conn. Its QUIT/close errors are cleanup
	// failures after message delivery and must not turn a successful send into
	// a retryable delivery failure.
	defer func() { _ = client.Close() }()

	if cfg.Username != "" || cfg.Password != "" {
		if _, ok := client.TLSConnectionState(); !ok {
			return fmt.Errorf("email: refusing SMTP authentication without TLS")
		}
		if cfg.Username == "" {
			return fmt.Errorf("email: SMTP username is required when a password is configured")
		}
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("email: auth: %w", err)
		}
	}

	if err := client.Mail(cfg.From); err != nil {
		return fmt.Errorf("email: mail from: %w", err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("email: rcpt to %s: %w", rcpt, err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("email: data: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("email: write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("email: close data: %w", err)
	}

	if err := client.Quit(); err != nil {
		return fmt.Errorf("email: quit: %w", err)
	}
	return nil
}

// buildMultipartBody constructs a multipart/alternative MIME message with plain text and HTML parts.
func buildMultipartBody(subject, plainText, from string, to []string, fqdn ...string) ([]byte, error) {
	return buildMultipartBodyWithAttachments(subject, plainText, from, to, nil, "", fqdn...)
}

func buildMultipartBodyWithAttachments(subject, plainText, from string, to []string, attachments []Attachment, replyTo string, fqdn ...string) ([]byte, error) {
	if err := validateMessageHeaders(subject, plainText, from, to, replyTo); err != nil {
		return nil, err
	}
	if len(attachments) > 0 {
		return buildMultipartMixedBody(subject, plainText, from, to, attachments, replyTo, fqdn...)
	}
	fromAddress, _ := mail.ParseAddress(from)
	messageID, err := newMessageID(messageIDDomain(fromAddress.Address, fqdn))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	boundary := writer.Boundary()

	// Write headers
	buf.Reset()
	fmt.Fprintf(&buf, "From: %s\r\n", fromAddress.String())
	fmt.Fprintf(&buf, "To: %s\r\n", to[0])
	if replyTo != "" {
		fmt.Fprintf(&buf, "Reply-To: %s\r\n", replyTo)
	}
	fmt.Fprintf(&buf, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", subject))
	fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "Message-ID: %s\r\n", messageID)
	fmt.Fprint(&buf, "Auto-Submitted: auto-generated\r\n")
	fmt.Fprintf(&buf, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=%q\r\n", boundary)
	fmt.Fprintf(&buf, "\r\n")

	// Plain text part
	textHeader := make(textproto.MIMEHeader)
	textHeader.Set("Content-Type", "text/plain; charset=UTF-8")
	textHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	textPart, err := writer.CreatePart(textHeader)
	if err != nil {
		return nil, err
	}
	qpWriter := quotedprintable.NewWriter(textPart)
	if _, err = qpWriter.Write([]byte(plainText)); err != nil {
		return nil, err
	}
	if err = qpWriter.Close(); err != nil {
		return nil, err
	}

	// HTML part
	htmlHeader := make(textproto.MIMEHeader)
	htmlHeader.Set("Content-Type", "text/html; charset=UTF-8")
	htmlHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	htmlPart, err := writer.CreatePart(htmlHeader)
	if err != nil {
		return nil, err
	}
	qpWriter = quotedprintable.NewWriter(htmlPart)
	htmlBody := plainToHTML(plainText)
	if _, err = qpWriter.Write([]byte(htmlBody)); err != nil {
		return nil, err
	}
	if err = qpWriter.Close(); err != nil {
		return nil, err
	}

	if err = writer.Close(); err != nil {
		return nil, err
	}

	return foldMessageHeaders(buf.Bytes())
}

func buildMultipartMixedBody(subject, plainText, from string, to []string, attachments []Attachment, replyTo string, fqdn ...string) ([]byte, error) {
	if err := validateMessageHeaders(subject, plainText, from, to, replyTo); err != nil {
		return nil, err
	}
	fromAddress, _ := mail.ParseAddress(from)
	messageID, err := newMessageID(messageIDDomain(fromAddress.Address, fqdn))
	if err != nil {
		return nil, err
	}
	var alternative bytes.Buffer
	altWriter := multipart.NewWriter(&alternative)
	altBoundary := altWriter.Boundary()
	for _, part := range []struct{ contentType, value string }{
		{"text/plain; charset=UTF-8", plainText},
		{"text/html; charset=UTF-8", plainToHTML(plainText)},
	} {
		header := make(textproto.MIMEHeader)
		header.Set("Content-Type", part.contentType)
		header.Set("Content-Transfer-Encoding", "quoted-printable")
		bodyPart, err := altWriter.CreatePart(header)
		if err != nil {
			return nil, err
		}
		qp := quotedprintable.NewWriter(bodyPart)
		if _, err := qp.Write([]byte(part.value)); err != nil {
			return nil, err
		}
		if err := qp.Close(); err != nil {
			return nil, err
		}
	}
	if err := altWriter.Close(); err != nil {
		return nil, err
	}

	var message bytes.Buffer
	writer := multipart.NewWriter(&message)
	fmt.Fprintf(&message, "From: %s\r\n", fromAddress.String())
	fmt.Fprintf(&message, "To: %s\r\n", to[0])
	if replyTo != "" {
		fmt.Fprintf(&message, "Reply-To: %s\r\n", replyTo)
	}
	fmt.Fprintf(&message, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", subject))
	fmt.Fprintf(&message, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&message, "Message-ID: %s\r\n", messageID)
	fmt.Fprint(&message, "Auto-Submitted: auto-generated\r\n")
	fmt.Fprint(&message, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&message, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", writer.Boundary())
	altHeader := make(textproto.MIMEHeader)
	altHeader.Set("Content-Type", fmt.Sprintf("multipart/alternative; boundary=%q", altBoundary))
	altPart, err := writer.CreatePart(altHeader)
	if err != nil {
		return nil, err
	}
	if _, err := altPart.Write(alternative.Bytes()); err != nil {
		return nil, err
	}
	for _, attachment := range attachments {
		filename := mime.FormatMediaType("attachment", map[string]string{"filename": attachment.Filename})
		contentType := attachment.ContentType
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		header := make(textproto.MIMEHeader)
		header.Set("Content-Type", contentType)
		header.Set("Content-Disposition", filename)
		header.Set("Content-Transfer-Encoding", "base64")
		part, err := writer.CreatePart(header)
		if err != nil {
			return nil, err
		}
		encoder := base64.NewEncoder(base64.StdEncoding, part)
		if _, err := encoder.Write(attachment.Data); err != nil {
			return nil, err
		}
		if err := encoder.Close(); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return foldMessageHeaders(message.Bytes())
}

// plainToHTML converts a plain text email body to a simple styled HTML version.
func plainToHTML(plain string) string {
	escaped := html.EscapeString(plain)
	lines := strings.Split(escaped, "\n")
	var sb strings.Builder
	sb.WriteString("<!DOCTYPE html><html><head><meta charset=\"UTF-8\">")
	sb.WriteString("<style>body{font-family:sans-serif;max-width:600px;margin:0 auto;padding:20px;color:#222;}")
	sb.WriteString("pre{white-space:pre-wrap;}</style></head><body><pre>")
	for _, line := range lines {
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	sb.WriteString("</pre></body></html>")
	return sb.String()
}

// LoadTemplate loads a named template. Checks {config_dir}/template/email/ first,
// then falls back to the embedded default templates.
func (m *EmailManager) LoadTemplate(name string) (*Template, error) {
	template, err := m.loadTemplateForPreview(name)
	if err == nil {
		logTemplateWarnings(template)
		return template, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		log.Printf("email template %q override invalid; using embedded default: %v", name, err)
	}
	template, err = loadEmbeddedTemplate(name)
	if err == nil {
		logTemplateWarnings(template)
	}
	return template, err
}

func (m *EmailManager) loadTemplateForPreview(name string) (*Template, error) {
	filename := name + ".txt"

	// Try config directory override first
	if m.configDir != "" {
		diskPath := filepath.Join(m.configDir, "template", "email", filename)
		if data, err := os.ReadFile(diskPath); err == nil {
			template, parseErr := parseTemplate(name, data)
			if parseErr != nil {
				return nil, parseErr
			}
			if validationErrs := ValidateTemplate(template); len(validationErrs) > 0 {
				return nil, errors.Join(validationErrs...)
			}
			return template, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read template %q override: %w", name, err)
		}
	}
	return loadEmbeddedTemplate(name)
}

func loadEmbeddedTemplate(name string) (*Template, error) {
	filename := name + ".txt"
	data, err := fs.ReadFile(defaultTemplateFS, filename)
	if err != nil {
		return nil, fmt.Errorf("template %q not found: %w", name, err)
	}
	template, err := parseTemplate(name, data)
	if err != nil {
		return nil, err
	}
	if validationErrs := ValidateTemplate(template); len(validationErrs) > 0 {
		return nil, fmt.Errorf("template %q is invalid: %w", name, errors.Join(validationErrs...))
	}
	return template, nil
}

// parseTemplate parses a template file with "Subject: ..." + "---" + body format.
func parseTemplate(name string, data []byte) (*Template, error) {
	content := string(data)
	lines := strings.Split(content, "\n")

	if len(lines) < 3 {
		return nil, fmt.Errorf("template %q: too short", name)
	}

	// First line: "Subject: ..."
	subjectLine := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(subjectLine, "Subject: ") {
		return nil, fmt.Errorf("template %q: missing Subject line", name)
	}
	subject := strings.TrimPrefix(subjectLine, "Subject: ")

	// Find separator "---"
	bodyStart := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			bodyStart = i + 1
			break
		}
	}
	if bodyStart < 0 {
		return nil, fmt.Errorf("template %q: missing --- separator", name)
	}

	body := strings.TrimSpace(strings.Join(lines[bodyStart:], "\n"))

	return &Template{
		Name:    name,
		Subject: subject,
		Body:    body,
	}, nil
}

// Render substitutes {variable} placeholders in the template subject and body.
func (t *Template) Render(vars map[string]string) (subject, body string) {
	subject = t.Subject
	body = t.Body
	for k, v := range vars {
		placeholder := "{" + k + "}"
		subject = strings.ReplaceAll(subject, placeholder, v)
		body = strings.ReplaceAll(body, placeholder, v)
	}
	return subject, body
}

// SendTemplate loads a template, renders it with vars, and sends it.
func (m *EmailManager) SendTemplate(templateName string, to []string, vars map[string]string) error {
	tmpl, err := m.LoadTemplate(templateName)
	if err != nil {
		return fmt.Errorf("email: %w", err)
	}

	subject, body := tmpl.Render(completeTemplateVars(tmpl, m.templateVars(vars)))
	return m.SendDirect(&Message{
		To:      to,
		Subject: subject,
		Body:    body,
	})
}

// RenderTemplate loads, validates, and renders one template without sending it.
func (m *EmailManager) RenderTemplate(templateName string, vars map[string]string) (string, string, error) {
	return m.RenderLocalizedTemplate(templateName, "en", vars)
}

// RenderLocalizedTemplate loads, validates, localizes, and renders one template without sending it.
func (m *EmailManager) RenderLocalizedTemplate(templateName, lang string, vars map[string]string) (string, string, error) {
	template, err := m.LoadTemplate(templateName)
	if err != nil {
		return "", "", err
	}
	if validationErrs := ValidateTemplate(template); len(validationErrs) > 0 {
		return "", "", errors.Join(validationErrs...)
	}
	prepared := m.templateVars(vars)
	renderVars := localizedTemplateVars(templateName, lang, prepared)
	subject, body := template.Render(completeTemplateVars(template, renderVars))
	return subject, body, nil
}

// localizedLabelKeys are the field labels every email template draws from the
// email.body.* locale namespace rather than from caller-supplied data.
var localizedLabelKeys = []string{
	"label_time", "label_filename", "label_size", "label_error",
	"label_task", "label_event", "label_ip", "label_domain",
	"label_expires", "label_days_remaining", "label_new_expiry",
	"label_days_until_expiry", "label_next_retry", "label_next_run",
	"label_channel", "label_current_version", "label_new_version",
	"label_previous_version",
	"label_mode", "label_reason", "label_path", "label_used_percent", "label_free_space", "label_threshold",
	"label_tracking_id", "label_status_link", "label_cause", "label_recovery_time", "label_status", "label_cve_id", "label_replayed_writes", "label_conflicts",
	"label_since", "label_duration", "label_details", "label_attempts",
}

// emailLocaleStem maps a template file name to the stem the locale files use
// for its subject/heading/intro/action keys. The two namespaces were named
// independently, so the mapping is explicit rather than derived.
var emailLocaleStem = map[string]string{
	"security_alert":         "security_alert",
	"startup":                "startup",
	"shutdown":               "shutdown",
	"disk_low":               "disk_low",
	"database_error":         "database_error",
	"database_recovered":     "database_recovered",
	"backup_complete":        "backup_completed",
	"backup_failed":          "backup_failed",
	"ssl_expiring":           "ssl_expiring",
	"ssl_renewed":            "ssl_renewed",
	"ssl_renewal_failed":     "ssl_renewal_failed",
	"scheduler_error":        "task_failed",
	"update_available":       "update_available",
	"update_installed":       "update_installed",
	"update_failed":          "update_failed",
	"update_staged":          "update_staged",
	"security_report_ack":    "security_report_ack",
	"security_report_status": "security_report_status",
	"maintenance_entered":    "maintenance_entered",
	"self_healing_exhausted": "self_healing_exhausted",
	"maintenance_recovered":  "maintenance_recovered",
	"test":                   "test",
}

// expandLocalizedVars substitutes {name} placeholders inside a translated
// string from the caller's data values. Render walks its map in random order,
// so a nested placeholder must be resolved before the value is merged in.
func expandLocalizedVars(s string, vars map[string]string) string {
	if !strings.Contains(s, "{") {
		return s
	}
	return emailVariablePattern.ReplaceAllStringFunc(s, func(placeholder string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(placeholder, "{"), "}")
		if value, ok := vars[name]; ok && value != "" {
			return value
		}
		return "n/a"
	})
}

// SendLocalizedTemplate renders templateName in lang, resolving every
// localized variable from the email.subjects.* / email.body.* locale
// namespaces before falling through to the caller's data vars.
func (m *EmailManager) SendLocalizedTemplate(templateName, lang string, to []string, vars map[string]string) error {
	return m.SendTemplate(templateName, to, localizedTemplateVars(templateName, lang, m.templateVars(vars)))
}

func completeTemplateVars(template *Template, vars map[string]string) map[string]string {
	complete := make(map[string]string, len(vars))
	for key, value := range vars {
		complete[key] = value
	}
	if template == nil {
		return complete
	}
	for _, part := range []string{template.Subject, template.Body} {
		for _, match := range emailVariablePattern.FindAllStringSubmatch(part, -1) {
			if value, ok := complete[match[1]]; !ok || value == "" {
				complete[match[1]] = "n/a"
			}
		}
	}
	return complete
}

func localizedTemplateVars(templateName, lang string, vars map[string]string) map[string]string {
	if !i18n.IsEnabled(lang) {
		lang = "en"
	}
	stem := emailLocaleStem[templateName]
	if stem == "" {
		stem = templateName
	}
	subjectStem := stem
	if stem == "test" {
		subjectStem = "test_email"
	}

	keys := map[string]string{
		"subject":   "email.subjects." + subjectStem,
		"heading":   "email.body." + stem + "_heading",
		"intro":     "email.body." + stem + "_intro",
		"action":    "email.body." + stem + "_action",
		"from_line": "email.body.from",
	}
	for _, k := range localizedLabelKeys {
		keys[k] = "email.body." + k
	}

	merged := make(map[string]string, len(vars)+len(keys))
	for k, v := range vars {
		merged[k] = v
	}
	for name, key := range keys {
		v := i18n.Translate(lang, key)
		if v == "" || v == key {
			continue
		}
		merged[name] = expandLocalizedVars(v, vars)
	}
	return merged
}

// DefaultTemplateNames returns the names of all embedded templates.
func DefaultTemplateNames() ([]string, error) {
	entries, err := fs.ReadDir(defaultTemplateFS, ".")
	if err != nil {
		return nil, err
	}

	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".txt") {
			names = append(names, strings.TrimSuffix(e.Name(), ".txt"))
		}
	}
	return names, nil
}
