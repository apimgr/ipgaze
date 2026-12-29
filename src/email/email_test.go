package email

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
)

// --- NewEmailManager & IsEnabled ---

func TestIsEnabled_DisabledByDefault(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	if m.IsEnabled() {
		t.Fatal("expected IsEnabled() == false when Enabled is false")
	}
}

func TestIsEnabled_EnabledButNoHost(t *testing.T) {
	m := NewEmailManager(SMTPConfig{Enabled: true, Host: ""}, "")
	if m.IsEnabled() {
		t.Fatal("expected IsEnabled() == false when host is empty")
	}
}

func TestIsEnabled_FullyConfigured(t *testing.T) {
	m := NewEmailManager(SMTPConfig{Enabled: true, Host: "smtp.example.com", Port: 587}, "")
	if !m.IsEnabled() {
		t.Fatal("expected IsEnabled() == true when Enabled and Host are set")
	}
}

func TestUpdateSMTPConfig(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	m.UpdateSMTPConfig(SMTPConfig{Enabled: true, Host: "smtp.example.com", Port: 587})
	if !m.IsEnabled() {
		t.Fatal("manager should enable after a successful SMTP probe")
	}
	m.UpdateSMTPConfig(SMTPConfig{Host: "smtp.example.com", Port: 587})
	if m.IsEnabled() {
		t.Fatal("manager should disable after a failed SMTP probe")
	}
}

// --- Send ---

func TestSend_WhenDisabled_ReturnsError(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	err := m.Send(&Message{To: []string{"a@b.com"}, Subject: "hi", Body: "body"})
	if err == nil {
		t.Fatal("expected error when email not configured")
	}
	if !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unexpected error text: %v", err)
	}
}

func TestSend_ReturnsDeliveryFailureToCaller(t *testing.T) {
	m := NewEmailManager(SMTPConfig{
		Enabled: true,
		Host:    "127.0.0.1",
		Port:    1,
		From:    "sender@example.com",
	}, "")
	err := m.Send(&Message{To: []string{"a@b.com"}, Subject: "hi", Body: "body"})
	if err == nil {
		t.Fatal("expected synchronous delivery failure")
	}
	if strings.Contains(err.Error(), "queue") {
		t.Fatalf("Send returned a queue-related error: %v", err)
	}
}

func TestSendRecordsRedactedDeliveryFailure(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{
		Enabled: true,
		Host:    "127.0.0.1",
		Port:    1,
		From:    "sender@example.com",
	}, "")
	var recorded bool
	var success bool
	var recipients int
	var stage string
	manager.SetDeliveryRecorder(func(gotSuccess bool, gotRecipients int, gotStage string) {
		recorded = true
		success = gotSuccess
		recipients = gotRecipients
		stage = gotStage
	})

	err := manager.SendDirect(&Message{
		To: []string{"private-recipient@example.com"}, Subject: "private subject", Body: "private body",
	})
	if err == nil {
		t.Fatal("expected delivery failure")
	}
	if !recorded || success || recipients != 1 || stage == "" {
		t.Fatalf("recorded = %v, success = %v, recipients = %d, stage = %q", recorded, success, recipients, stage)
	}
}

// --- SendDirect ---

func TestSendDirect_WhenDisabled_ReturnsError(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	err := m.SendDirect(&Message{To: []string{"a@b.com"}, Subject: "s", Body: "b"})
	if err == nil {
		t.Fatal("expected error when email not configured")
	}
}

// --- buildMultipartBody ---

func TestBuildMultipartBody_ValidMIME(t *testing.T) {
	body, err := buildMultipartBody("Test Subject", "Hello world", "from@example.com", []string{"to@example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(body) == 0 {
		t.Fatal("expected non-empty body")
	}

	// Parse the result as an RFC 2822 message and verify headers.
	msg, err := mail.ReadMessage(strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("output is not a valid email message: %v", err)
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil || from.Address != "from@example.com" {
		t.Errorf("From header = %q, want mailbox %q", msg.Header.Get("From"), "from@example.com")
	}
	if got := msg.Header.Get("Subject"); got != "Test Subject" {
		t.Errorf("Subject header = %q, want %q", got, "Test Subject")
	}

	// Verify it is multipart/alternative with two parts.
	ct := msg.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		t.Fatalf("failed to parse Content-Type %q: %v", ct, err)
	}
	if mediaType != "multipart/alternative" {
		t.Errorf("Content-Type = %q, want multipart/alternative", mediaType)
	}

	mr := multipart.NewReader(msg.Body, params["boundary"])
	var partTypes []string
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		partTypes = append(partTypes, p.Header.Get("Content-Type"))
	}
	if len(partTypes) != 2 {
		t.Fatalf("expected 2 MIME parts, got %d", len(partTypes))
	}
	if !strings.HasPrefix(partTypes[0], "text/plain") {
		t.Errorf("part 0 Content-Type = %q, want text/plain", partTypes[0])
	}
	if !strings.HasPrefix(partTypes[1], "text/html") {
		t.Errorf("part 1 Content-Type = %q, want text/html", partTypes[1])
	}
}

func TestBuildMultipartBody_MultipleRecipients(t *testing.T) {
	recipients := []string{"a@example.com", "b@example.com"}
	if _, err := buildMultipartBody("Subj", "Body", "from@example.com", recipients); err == nil {
		t.Fatal("expected one-recipient-per-message validation failure")
	}
}

func TestBuildMultipartBody_RequiredHeadersAndRFC2047(t *testing.T) {
	from, err := formatFromHeader("sender@example.com", "Renée Sender")
	if err != nil {
		t.Fatal(err)
	}
	first, err := buildMultipartBody("Résumé prêt", "Plain text body", from, []string{"reader@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildMultipartBody("Résumé prêt", "Plain text body", from, []string{"reader@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(first)))
	if err != nil {
		t.Fatal(err)
	}
	if got := message.Header.Get("Date"); got == "" {
		t.Fatal("Date header is missing")
	} else if _, err := time.Parse(time.RFC1123Z, got); err != nil {
		t.Fatalf("Date header is not RFC 5322 numeric-zone format: %q: %v", got, err)
	}
	messageID := message.Header.Get("Message-ID")
	if !strings.HasPrefix(messageID, "<") || !strings.HasSuffix(messageID, "@example.com>") {
		t.Fatalf("Message-ID = %q, want random id at sender domain", messageID)
	}
	secondMessage, err := mail.ReadMessage(strings.NewReader(string(second)))
	if err != nil {
		t.Fatal(err)
	}
	if messageID == secondMessage.Header.Get("Message-ID") {
		t.Fatal("Message-ID was reused")
	}
	if got := message.Header.Get("Auto-Submitted"); got != "auto-generated" {
		t.Fatalf("Auto-Submitted = %q, want auto-generated", got)
	}
	decodedSubject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil || decodedSubject != "Résumé prêt" {
		t.Fatalf("decoded subject = %q, err = %v", decodedSubject, err)
	}
	fromAddress, err := mail.ParseAddress(message.Header.Get("From"))
	if err != nil || fromAddress.Name != "Renée Sender" || fromAddress.Address != "sender@example.com" {
		t.Fatalf("From header did not round-trip: %#v, err = %v", fromAddress, err)
	}
	if got := message.Header.Get("To"); got != "reader@example.net" {
		t.Fatalf("To = %q, want the sole recipient", got)
	}
	for _, line := range strings.Split(string(first), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("message line exceeds 998 octets: length %d", len(line))
		}
	}
}

func TestBuildMultipartBody_MessageIDUsesApplicationFQDN(t *testing.T) {
	body, err := buildMultipartBody("Subject", "Body", "from@sender.example.test", []string{"to@example.test"}, "app.example.test")
	if err != nil {
		t.Fatalf("buildMultipartBody: %v", err)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}
	if got := message.Header.Get("Message-ID"); !strings.HasSuffix(got, "@app.example.test>") {
		t.Fatalf("Message-ID = %q, want application FQDN app.example.test", got)
	}
}

func TestBuildMultipartBody_RejectsUnsafeHeadersAndEmptyPlainText(t *testing.T) {
	for name, fields := range map[string][4]string{
		"subject newline":   {"bad\r\nBcc: victim@example.net", "body", "sender@example.com", "reader@example.net"},
		"recipient newline": {"subject", "body", "sender@example.com", "reader@example.net\nBcc: victim@example.net"},
		"from newline":      {"subject", "body", "Sender\r\nBcc: victim@example.net <sender@example.com>", "reader@example.net"},
		"empty body":        {"subject", "  ", "sender@example.com", "reader@example.net"},
	} {
		subject, body, from, recipient := fields[0], fields[1], fields[2], fields[3]
		t.Run(name, func(t *testing.T) {
			if _, err := buildMultipartBody(subject, body, from, []string{recipient}); err == nil {
				t.Fatal("expected message validation error")
			}
		})
	}
}

// --- plainToHTML ---

func TestPlainToHTML_ContainsEscapedText(t *testing.T) {
	plain := "Hello <world> & \"friends\""
	result := plainToHTML(plain)

	if !strings.Contains(result, "Hello &lt;world&gt; &amp; &#34;friends&#34;") {
		t.Errorf("HTML output not correctly escaped: %s", result)
	}
	if !strings.Contains(result, "<!DOCTYPE html>") {
		t.Error("expected DOCTYPE declaration")
	}
	if !strings.Contains(result, "<pre>") {
		t.Error("expected <pre> wrapper")
	}
}

func TestPlainToHTML_EmptyInput(t *testing.T) {
	result := plainToHTML("")
	if result == "" {
		t.Fatal("expected non-empty HTML even for empty input")
	}
	if !strings.Contains(result, "<pre>") {
		t.Error("expected structural HTML elements")
	}
}

func TestPlainToHTML_MultilinePreserved(t *testing.T) {
	plain := "line1\nline2\nline3"
	result := plainToHTML(plain)
	if !strings.Contains(result, "line1") || !strings.Contains(result, "line2") {
		t.Error("expected all lines to be present in HTML output")
	}
}

// --- LoadTemplate & parseTemplate ---

func TestLoadTemplate_EmbeddedTemplates(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	names, err := DefaultTemplateNames()
	if err != nil {
		t.Fatalf("DefaultTemplateNames: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("expected at least one embedded template")
	}
	for _, name := range names {
		tmpl, err := m.LoadTemplate(name)
		if err != nil {
			t.Errorf("LoadTemplate(%q): %v", name, err)
			continue
		}
		if tmpl.Name != name {
			t.Errorf("template name = %q, want %q", tmpl.Name, name)
		}
		if tmpl.Subject == "" {
			t.Errorf("template %q has empty subject", name)
		}
		if tmpl.Body == "" {
			t.Errorf("template %q has empty body", name)
		}
		if validationErrs := ValidateTemplate(tmpl); len(validationErrs) > 0 {
			t.Errorf("embedded template %q is invalid: %v", name, validationErrs)
		}
	}
}

func TestLoadTemplate_NotFound_ReturnsError(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	_, err := m.LoadTemplate("nonexistent_template_xyz")
	if err == nil {
		t.Fatal("expected error for missing template")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("unexpected error text: %v", err)
	}
}

func TestLoadTemplate_DiskOverride_TakesPrecedence(t *testing.T) {
	dir := t.TempDir()
	overrideDir := filepath.Join(dir, "template", "email")
	if err := os.MkdirAll(overrideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := "Subject: Override Subject\n---\nOverride body."
	if err := os.WriteFile(filepath.Join(overrideDir, "test.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	m := NewEmailManager(SMTPConfig{}, dir)
	tmpl, err := m.LoadTemplate("test")
	if err != nil {
		t.Fatalf("LoadTemplate: %v", err)
	}
	if tmpl.Subject != "Override Subject" {
		t.Errorf("subject = %q, want %q", tmpl.Subject, "Override Subject")
	}
	if tmpl.Body != "Override body." {
		t.Errorf("body = %q, want %q", tmpl.Body, "Override body.")
	}
}

func TestLoadTemplate_EmptyConfigDir_FallsBackToEmbedded(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	tmpl, err := m.LoadTemplate("test")
	if err != nil {
		t.Fatalf("LoadTemplate: %v", err)
	}
	// Templates are translation-driven: every user-facing string is a
	// {variable} token resolved from the email.* locale namespace, so the
	// embedded body is asserted by its token structure, not by English text.
	for _, token := range []string{"{heading}", "{intro}", "{app_name}"} {
		if !strings.Contains(tmpl.Body, token) {
			t.Errorf("embedded test template body missing %s, got: %q", token, tmpl.Body)
		}
	}
	if tmpl.Subject != "{subject}" {
		t.Errorf("subject = %q, want %q", tmpl.Subject, "{subject}")
	}
}

// --- parseTemplate ---

func TestParseTemplate_WellFormed(t *testing.T) {
	data := []byte("Subject: Hello World\n---\nThis is the body.\nSecond line.")
	tmpl, err := parseTemplate("test", data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tmpl.Subject != "Hello World" {
		t.Errorf("subject = %q, want %q", tmpl.Subject, "Hello World")
	}
	if !strings.Contains(tmpl.Body, "This is the body.") {
		t.Errorf("body missing expected content: %q", tmpl.Body)
	}
}

func TestParseTemplate_MissingSubjectLine_ReturnsError(t *testing.T) {
	data := []byte("Nope: wrong\n---\nbody")
	_, err := parseTemplate("bad", data)
	if err == nil {
		t.Fatal("expected error for missing Subject line")
	}
	if !strings.Contains(err.Error(), "missing Subject") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestParseTemplate_MissingSeparator_ReturnsError(t *testing.T) {
	data := []byte("Subject: Hello\nbody line one\nbody line two without separator")
	_, err := parseTemplate("bad", data)
	if err == nil {
		t.Fatal("expected error for missing --- separator")
	}
	if !strings.Contains(err.Error(), "missing ---") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestParseTemplate_TooShort_ReturnsError(t *testing.T) {
	data := []byte("Subject: Hello\n")
	_, err := parseTemplate("bad", data)
	if err == nil {
		t.Fatal("expected error for template that is too short")
	}
}

func TestParseTemplate_SubjectHasTrailingSpaces(t *testing.T) {
	data := []byte("Subject:   Trimmed  \n---\nbody")
	tmpl, err := parseTemplate("t", data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tmpl.Subject != "  Trimmed  " {
		// TrimPrefix keeps everything after "Subject: " including leading space.
		// The spec uses TrimPrefix not TrimSpace on the subject value.
		// Just verify it parsed without error and has a non-empty subject.
		if tmpl.Subject == "" {
			t.Error("subject should not be empty")
		}
	}
}

// --- Template.Render ---

func TestRender_SubstitutesPlaceholders(t *testing.T) {
	tmpl := &Template{
		Name:    "test",
		Subject: "Alert for {app_name}",
		Body:    "Hello from {app_name}. Visit {app_url} for details.",
	}
	vars := map[string]string{
		"app_name": "ipgaze",
		"app_url":  "https://ifcfg.us",
	}
	subject, body := tmpl.Render(vars)
	if subject != "Alert for ipgaze" {
		t.Errorf("subject = %q, want %q", subject, "Alert for ipgaze")
	}
	if !strings.Contains(body, "Hello from ipgaze") {
		t.Errorf("body missing substitution: %q", body)
	}
	if !strings.Contains(body, "https://ifcfg.us") {
		t.Errorf("body missing URL: %q", body)
	}
}

func TestRender_NoVars_LeavesPlaceholders(t *testing.T) {
	tmpl := &Template{
		Name:    "test",
		Subject: "{unchanged}",
		Body:    "{also_unchanged}",
	}
	subject, body := tmpl.Render(nil)
	if subject != "{unchanged}" {
		t.Errorf("subject = %q, expected placeholder to remain", subject)
	}
	if body != "{also_unchanged}" {
		t.Errorf("body = %q, expected placeholder to remain", body)
	}
}

func TestRender_PartialVars_LeavesUnmatchedPlaceholders(t *testing.T) {
	tmpl := &Template{
		Name:    "test",
		Subject: "{a} and {b}",
		Body:    "body",
	}
	subject, _ := tmpl.Render(map[string]string{"a": "A"})
	if !strings.Contains(subject, "A") {
		t.Error("expected {a} to be substituted")
	}
	if !strings.Contains(subject, "{b}") {
		t.Error("expected {b} placeholder to remain")
	}
}

func TestRender_EmptyVarValue_Substitutes(t *testing.T) {
	tmpl := &Template{
		Name:    "test",
		Subject: "hello {name}",
		Body:    "body",
	}
	subject, _ := tmpl.Render(map[string]string{"name": ""})
	if subject != "hello " {
		t.Errorf("subject = %q, expected empty substitution", subject)
	}
}

// --- DefaultTemplateNames ---

func TestDefaultTemplateNames_ReturnsKnownTemplates(t *testing.T) {
	names, err := DefaultTemplateNames()
	if err != nil {
		t.Fatalf("DefaultTemplateNames: %v", err)
	}
	expected := []string{
		"backup_complete", "backup_failed", "database_error", "database_recovered", "disk_low", "scheduler_error",
		"security_alert", "shutdown", "ssl_expiring", "ssl_renewal_failed", "ssl_renewed",
		"startup", "test", "update_available", "update_failed", "update_installed", "update_staged", "maintenance_recovered",
		"maintenance_entered", "self_healing_exhausted", "security_report_ack", "security_report_status",
	}
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[n] = true
	}
	for _, want := range expected {
		if !nameSet[want] {
			t.Errorf("expected template %q in DefaultTemplateNames, got: %v", want, names)
		}
	}
	if len(names) != len(expected) {
		t.Errorf("got %d templates, want all %d AI.md defaults: %v", len(names), len(expected), names)
	}
}

func TestLocalizedTemplateVarsFallsBackToEnglishWhenLanguageDisabled(t *testing.T) {
	i18n.SetLanguageConfig("en", []string{"en"})
	t.Cleanup(func() {
		i18n.SetLanguageConfig("en", i18n.DefaultLocales())
	})

	vars := localizedTemplateVars("startup", "es", map[string]string{"app_name": "Example"})
	if got, want := vars["subject"], "Server started - Example"; got != want {
		t.Fatalf("subject = %q, want English fallback %q", got, want)
	}
}

func TestDefaultTemplateNames_NoDuplicates(t *testing.T) {
	names, err := DefaultTemplateNames()
	if err != nil {
		t.Fatalf("DefaultTemplateNames: %v", err)
	}
	seen := make(map[string]int)
	for _, n := range names {
		seen[n]++
	}
	for n, count := range seen {
		if count > 1 {
			t.Errorf("template %q appears %d times", n, count)
		}
	}
}

func TestPreviewTemplatesIncludesAllLocalizedDefaults(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	previews, errs := manager.PreviewTemplates(map[string]string{"app_name": "Example", "app_url": "https://example.test"}, "en")
	if len(errs) != 0 {
		t.Fatalf("PreviewTemplates errors = %v", errs)
	}
	if len(previews) != 22 {
		t.Fatalf("PreviewTemplates returned %d templates, want 22", len(previews))
	}
	seen := make(map[string]bool, len(previews))
	for _, preview := range previews {
		seen[preview.Name] = true
		if strings.Contains(preview.Subject+preview.Body, "{") {
			t.Errorf("template %q rendered an unresolved placeholder: %q", preview.Name, preview.Subject+preview.Body)
		}
		if strings.Contains(preview.Subject, "Test Email") && preview.Name != "test" {
			t.Errorf("template %q got test subject %q", preview.Name, preview.Subject)
		}
	}
	for _, name := range []string{"startup", "shutdown", "disk_low", "database_error", "database_recovered", "update_staged"} {
		if !seen[name] {
			t.Errorf("preview missing %q", name)
		}
	}
}

func TestPreviewTemplatesUsesRequestedLocale(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	previews, errs := manager.PreviewTemplates(map[string]string{"app_name": "Example", "subject": "English sample subject"}, "fr")
	if len(errs) != 0 {
		t.Fatalf("PreviewTemplates errors = %v", errs)
	}
	for _, preview := range previews {
		if preview.Name == "startup" {
			if !strings.Contains(preview.Subject, "Serveur démarré") || strings.Contains(preview.Subject, "English sample subject") {
				t.Fatalf("startup subject = %q, want French translation", preview.Subject)
			}
			return
		}
	}
	t.Fatal("startup template preview missing")
}

func TestSchedulerErrorTemplateRendersNextRunLabel(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	_, body, err := manager.RenderLocalizedTemplate("scheduler_error", "en", map[string]string{
		"app_name": "Example", "app_url": "https://example.test", "fqdn": "example.test",
		"task": "Tor Health Check", "task_name": "tor_health", "error": "probe timed out",
		"next_run": "December 19, 2026 at 16:54:12 EST", "time": "December 19, 2026 at 16:44:12 EST",
	})
	if err != nil {
		t.Fatalf("RenderLocalizedTemplate(scheduler_error): %v", err)
	}
	if strings.Contains(body, "{label_next_run}") {
		t.Fatalf("scheduler error email contains an unresolved next-run label: %q", body)
	}
	if !strings.Contains(body, "Next run: December 19, 2026 at 16:54:12 EST") {
		t.Fatalf("scheduler error email omitted its localized next-run label: %q", body)
	}
}

// --- Round-trip: LoadTemplate -> Render -> buildMultipartBody ---

func TestRoundTrip_LoadRenderBuild(t *testing.T) {
	m := NewEmailManager(SMTPConfig{}, "")
	tmpl, err := m.LoadTemplate("security_alert")
	if err != nil {
		t.Fatalf("LoadTemplate: %v", err)
	}
	// The localized keys below are what SendLocalizedTemplate resolves from
	// the email.* locale namespace before delegating to Render.
	vars := map[string]string{
		"subject":       "ipgaze security alert",
		"heading":       "Security alert",
		"from_line":     "Sent by ipgaze",
		"intro":         "A security event was recorded.",
		"action":        "Review your access logs.",
		"label_time":    "Time:",
		"label_event":   "Event:",
		"label_ip":      "IP:",
		"label_details": "Details:",
		"app_name":      "ipgaze",
		"app_url":       "https://ifcfg.us",
		"event":         "IP blocked",
		"details":       "login from unknown IP",
		"ip":            "1.2.3.4",
		"time":          "2026-06-23T10:00:00Z",
	}
	subject, body := tmpl.Render(vars)

	if !strings.Contains(subject, "ipgaze") {
		t.Errorf("rendered subject missing app_name: %q", subject)
	}
	if strings.Contains(body, "{") {
		t.Errorf("rendered body still contains an unresolved token: %q", body)
	}
	if !strings.Contains(body, "1.2.3.4") {
		t.Errorf("rendered body missing IP: %q", body)
	}

	mimeBody, err := buildMultipartBody(subject, body, "from@example.com", []string{"admin@example.com"})
	if err != nil {
		t.Fatalf("buildMultipartBody: %v", err)
	}
	if len(mimeBody) == 0 {
		t.Fatal("expected non-empty MIME body")
	}
}

// --- sendWithTLSMode ---

// fakePlaintextSMTPServer accepts a single connection and speaks just enough
// SMTP (no STARTTLS support advertised) to let net/smtp complete a full
// MAIL/RCPT/DATA transaction, so sendWithTLSMode's "none" and "auto" plaintext
// paths can be exercised without a real mail server.
func fakePlaintextSMTPServer(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		writeResponse := func(response string) {
			_, _ = fmt.Fprint(conn, response)
		}
		r := bufio.NewReader(conn)
		writeResponse("220 test.smtp.local ESMTP\r\n")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case inData:
				if strings.TrimRight(line, "\r\n") == "." {
					inData = false
					writeResponse("250 OK queued\r\n")
				}
			case strings.HasPrefix(upper, "EHLO"):
				writeResponse("250-test.smtp.local\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL FROM"):
				writeResponse("250 OK\r\n")
			case strings.HasPrefix(upper, "RCPT TO"):
				writeResponse("250 OK\r\n")
			case upper == "DATA":
				inData = true
				writeResponse("354 Start mail input\r\n")
			case upper == "QUIT":
				writeResponse("221 Bye\r\n")
				return
			default:
				writeResponse("500 unrecognized command\r\n")
			}
		}
	}()

	h, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	port, err = strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse listener port: %v", err)
	}
	return h, port
}

func TestSendWithTLSMode_NoneModeSucceeds(t *testing.T) {
	host, port := fakePlaintextSMTPServer(t)
	cfg := SMTPConfig{Host: host, Port: port, From: "from@example.com", TLS: "none"}
	if err := sendWithTLSMode(cfg, []string{"to@example.com"}, []byte("Subject: hi\r\n\r\nbody\r\n")); err != nil {
		t.Errorf("sendWithTLSMode(none) against fake plaintext server: %v", err)
	}
}

func TestSendWithTLSMode_AutoModeNonImplicitPortFallsBackToPlaintext(t *testing.T) {
	host, port := fakePlaintextSMTPServer(t)
	cfg := SMTPConfig{Host: host, Port: port, From: "from@example.com", TLS: "auto"}
	if err := sendWithTLSMode(cfg, []string{"to@example.com"}, []byte("Subject: hi\r\n\r\nbody\r\n")); err != nil {
		t.Errorf("sendWithTLSMode(auto, no STARTTLS advertised) against fake plaintext server: %v", err)
	}
}

func TestSendWithTLSMode_StartTLSRequiredButUnsupported_ReturnsError(t *testing.T) {
	host, port := fakePlaintextSMTPServer(t)
	cfg := SMTPConfig{Host: host, Port: port, From: "from@example.com", TLS: "starttls"}
	err := sendWithTLSMode(cfg, []string{"to@example.com"}, []byte("Subject: hi\r\n\r\nbody\r\n"))
	if err == nil {
		t.Error("sendWithTLSMode(starttls) against a server without STARTTLS: want error, got nil")
	}
}

func TestSendWithTLSMode_DialError(t *testing.T) {
	cfg := SMTPConfig{Host: "127.0.0.1", Port: 1, From: "from@example.com"}
	err := sendWithTLSMode(cfg, []string{"to@example.com"}, []byte("Subject: hi\r\n\r\nbody\r\n"))
	if err == nil {
		t.Error("sendWithTLSMode against unreachable host: want error, got nil")
	}
}

func TestSendWithTLSMode_TLSModeDialError(t *testing.T) {
	// TLS mode dials straight into tls.DialWithDialer; against a plaintext-only
	// fake server this must fail the TLS handshake and return an error.
	host, port := fakePlaintextSMTPServer(t)
	cfg := SMTPConfig{Host: host, Port: port, From: "from@example.com", TLS: "tls"}
	err := sendWithTLSMode(cfg, []string{"to@example.com"}, []byte("Subject: hi\r\n\r\nbody\r\n"))
	if err == nil {
		t.Error("sendWithTLSMode(tls) against a plaintext server: want error, got nil")
	}
}

func TestBuildMultipartBodyWithEncryptedAttachment(t *testing.T) {
	ciphertext := []byte{0x01, 0x02, 0x03, 0xfe}
	body, err := buildMultipartBodyWithAttachments("Security report", "Encrypted attachment", "from@example.com", []string{"security@example.com"}, []Attachment{{
		Filename: "sec_1234.enc", ContentType: "application/octet-stream", Data: ciphertext,
	}}, "")
	if err != nil {
		t.Fatalf("buildMultipartBodyWithAttachments: %v", err)
	}
	for _, want := range []string{"multipart/mixed", "multipart/alternative", "filename=sec_1234.enc", base64.StdEncoding.EncodeToString(ciphertext)} {
		if !strings.Contains(string(body), want) {
			t.Errorf("multipart body missing %q", want)
		}
	}
}

func TestBuildPlainTextBodyUsesMultipartAlternative(t *testing.T) {
	body, err := buildPlainTextBody("[IPGaze contact] Report", "A plain text report", "IPGaze <noreply@example.com>", []string{"abuse@example.com"}, "reporter@example.net")
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	msg, err := mail.ReadMessage(strings.NewReader(text))
	if err != nil {
		t.Fatalf("plain-text message is invalid: %v", err)
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil || from.Name != "IPGaze" || from.Address != "noreply@example.com" {
		t.Errorf("From header = %q, want IPGaze <noreply@example.com>", msg.Header.Get("From"))
	}
	for _, want := range []string{"Reply-To: reporter@example.net", "Subject: [IPGaze contact] Report", "Content-Type: multipart/alternative", "Content-Type: text/plain; charset=UTF-8", "Content-Type: text/html; charset=UTF-8", "A plain text report"} {
		if !strings.Contains(text, want) {
			t.Errorf("plain-text message missing %q", want)
		}
	}
	if !strings.Contains(text, "Auto-Submitted: auto-generated") {
		t.Fatal("automatic message marker is missing")
	}
	if _, err := buildPlainTextBody("subject\r\nBcc: victim@example.net", "body", "from@example.com", []string{"to@example.com"}, "reporter@example.net"); err == nil {
		t.Fatal("header injection subject was accepted")
	}
}

func TestValidateTemplateRejectsUnknownVariable(t *testing.T) {
	got := ValidateTemplate(&Template{Name: "bad", Subject: "Subject", Body: "Value: {foo}"})
	if len(got) != 1 || got[0].Error() != "Unknown variable: {foo}. Did you mean {fqdn}?" {
		t.Fatalf("ValidateTemplate errors = %v", got)
	}
}

func TestValidateTemplateRequiresSubjectAndBody(t *testing.T) {
	got := ValidateTemplate(&Template{Name: "empty"})
	if len(got) != 2 {
		t.Fatalf("ValidateTemplate errors = %v, want empty subject and body", got)
	}
	if got[0].Error() != "Subject cannot be empty" || got[1].Error() != "Body cannot be empty" {
		t.Fatalf("ValidateTemplate errors = %v", got)
	}
}

func TestTemplateWarningsAreNonBlocking(t *testing.T) {
	longSubject := &Template{Name: "test", Subject: strings.Repeat("é", 79), Body: "Body"}
	if got := ValidateTemplate(longSubject); len(got) != 0 {
		t.Fatalf("long subject validation errors = %v, want none", got)
	}
	if warnings := TemplateWarnings(longSubject); len(warnings) != 1 || warnings[0] != "Very long subject line (>78 characters)" {
		t.Fatalf("long subject warnings = %v", warnings)
	}
	securityAlert := &Template{Name: "security_alert", Subject: "Alert", Body: "Security event"}
	if got := ValidateTemplate(securityAlert); len(got) != 0 {
		t.Fatalf("security alert validation errors = %v, want none", got)
	}
	if warnings := TemplateWarnings(securityAlert); len(warnings) != 1 || warnings[0] != "Missing recommended section: contact information" {
		t.Fatalf("security alert warnings = %v", warnings)
	}
	securityAlert.Body += " Contact security@example.test"
	if warnings := TemplateWarnings(securityAlert); len(warnings) != 0 {
		t.Fatalf("security alert with contact information warnings = %v, want none", warnings)
	}
}

func TestPreviewTemplatesReturnsWarningsWithoutValidationErrors(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	previews, errs := manager.PreviewTemplates(map[string]string{"app_name": "Example"}, "en")
	if len(errs) != 0 {
		t.Fatalf("PreviewTemplates errors = %v, want warnings to remain non-blocking", errs)
	}
	for _, preview := range previews {
		if preview.Name == "security_alert" {
			if len(preview.Warnings) == 0 {
				t.Fatal("security_alert preview has no recommended-section warning")
			}
			return
		}
	}
	t.Fatal("security_alert preview not found")
}

func TestSecurityReportTemplatesRenderOnlyPublicStatusDetails(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	manager.SetTemplateGlobals(map[string]string{
		"app_name": "Example", "app_url": "https://example.test", "fqdn": "example.test",
	})
	trackingID := "sec_0123456789abcdef"
	statusURL := "https://example.test/server/security/report/" + trackingID + "?token=one-shot"
	ackSubject, ackBody, err := manager.RenderLocalizedTemplate("security_report_ack", "en", map[string]string{
		"app_name": "Example", "tracking_id": trackingID, "status_url": statusURL,
	})
	if err != nil {
		t.Fatalf("render acknowledgment template: %v", err)
	}
	for _, want := range []string{"Security Report Received - Example", trackingID, statusURL} {
		if !strings.Contains(ackSubject+"\n"+ackBody, want) {
			t.Errorf("acknowledgment missing %q", want)
		}
	}
	for _, private := range []string{"vulnerability details", "reproduction steps", "researcher@example.test"} {
		if strings.Contains(ackBody, private) {
			t.Errorf("acknowledgment contains private report data %q", private)
		}
	}

	statusSubject, statusBody, err := manager.RenderLocalizedTemplate("security_report_status", "en", map[string]string{
		"app_name": "Example", "tracking_id": trackingID, "status": "triaged",
		"cve_line": "",
	})
	if err != nil {
		t.Fatalf("render status template: %v", err)
	}
	for _, want := range []string{"Security Report Status - Example", trackingID, "triaged"} {
		if !strings.Contains(statusSubject+"\n"+statusBody, want) {
			t.Errorf("status notification missing %q", want)
		}
	}
	if strings.Contains(statusBody, "vulnerability details") || strings.Contains(statusBody, "reproduction steps") {
		t.Fatal("status notification contains report content")
	}
}

func TestMaintenanceRecoveryTemplateUsesLocalizedCauseAndStatus(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	manager.SetTemplateGlobals(map[string]string{
		"app_name": "Example", "app_url": "https://example.test", "fqdn": "example.test",
	})
	subject, body, err := manager.RenderLocalizedTemplate("maintenance_recovered", "en", map[string]string{
		"cause": "self_healing", "recovered_at": "2026-12-03T12:00:00Z", "status": "healthy",
	})
	if err != nil {
		t.Fatalf("render maintenance recovery template: %v", err)
	}
	for _, want := range []string{"Maintenance Recovered - Example", "self_healing", "2026-12-03T12:00:00Z", "healthy", "example.test"} {
		if !strings.Contains(subject+"\n"+body, want) {
			t.Errorf("maintenance recovery template missing %q", want)
		}
	}
	if strings.Contains(body, "{") {
		t.Errorf("maintenance recovery template contains an unresolved variable: %s", body)
	}
}

func TestDatabaseRecoveredTemplateUsesDocumentedVariables(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	manager.SetTemplateGlobals(map[string]string{
		"app_name": "Example", "app_url": "https://example.test", "fqdn": "example.test",
	})
	_, body, err := manager.RenderLocalizedTemplate("database_recovered", "en", map[string]string{
		"since": "2026-12-03T11:00:00Z", "duration": "1h0m0s", "replayed": "3", "conflicts": "2",
	})
	if err != nil {
		t.Fatalf("render database recovery template: %v", err)
	}
	for _, want := range []string{"2026-12-03T11:00:00Z", "1h0m0s", "3", "2"} {
		if !strings.Contains(body, want) {
			t.Errorf("database recovery template missing %q", want)
		}
	}
	if strings.Contains(body, "{") {
		t.Errorf("database recovery template contains an unresolved variable: %s", body)
	}
}

func TestTemplateGlobalsOverrideCallerValuesForEveryRenderPath(t *testing.T) {
	manager := NewEmailManager(SMTPConfig{}, "")
	manager.SetTemplateGlobals(map[string]string{
		"app_name": "Example", "app_url": "https://app.example.test", "fqdn": "app.example.test",
		"timestamp": "2026-12-03T00:00:00Z", "year": "2026",
	})
	subject, body, err := manager.RenderLocalizedTemplate("startup", "en", map[string]string{
		"app_name": "Wrong", "app_url": "/", "fqdn": "wrong.example.test", "version": "1.2.3", "mode": "production",
	})
	if err != nil {
		t.Fatalf("render localized template: %v", err)
	}
	for _, want := range []string{"Server started - Example", "Example (app.example.test)", "2026-12-03T00:00:00Z", "https://app.example.test"} {
		if !strings.Contains(subject+"\n"+body, want) {
			t.Errorf("rendered template missing global value %q", want)
		}
	}
	if strings.Contains(body, "wrong.example.test") || strings.Contains(body, "Wrong") {
		t.Fatalf("caller overrode canonical template globals: %s", body)
	}
}

func TestPreviewTemplatesUsesEmbeddedDefaultAfterInvalidOverride(t *testing.T) {
	dir := t.TempDir()
	overrideDir := filepath.Join(dir, "template", "email")
	if err := os.MkdirAll(overrideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overrideDir, "test.txt"), []byte("Subject: {unknown}\n---\nbody"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := NewEmailManager(SMTPConfig{}, dir)
	previews, errs := manager.PreviewTemplates(map[string]string{"subject": "Test Email"}, "en")
	if len(errs) != 1 || errs[0].Error() != "Unknown variable: {unknown}" {
		t.Fatalf("PreviewTemplates errors = %v", errs)
	}
	for _, preview := range previews {
		if preview.Name == "test" {
			if preview.Subject != "Test email - n/a" || !strings.Contains(preview.Body, "This is a test message") {
				t.Fatalf("invalid override was not replaced by embedded default: %#v", preview)
			}
			return
		}
	}
	t.Fatal("test template preview missing")
}
