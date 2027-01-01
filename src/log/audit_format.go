package log

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type auditClassActivity struct {
	uid      int
	name     string
	activity int
}

var auditEventMapping = map[string]auditClassActivity{
	"security.ip_blocked":                  {3004, "Entity Management", 1},
	"security.ip_allowlisted":              {3004, "Entity Management", 1},
	"security.report_received":             {3004, "Entity Management", 1},
	"security.report_viewed":               {3004, "Entity Management", 2},
	"security.report_updated":              {3004, "Entity Management", 3},
	"security.ip_unblocked":                {3004, "Entity Management", 4},
	"security.ip_allowlist_removed":        {3004, "Entity Management", 4},
	"security.rate_limit_exceeded":         {2004, "Detection Finding", 1},
	"security.country_blocked":             {2004, "Detection Finding", 1},
	"security.csrf_failure":                {2004, "Detection Finding", 1},
	"security.audit_chain_broken":          {2004, "Detection Finding", 1},
	"security.invalid_token":               {2004, "Detection Finding", 1},
	"security.brute_force_detected":        {2004, "Detection Finding", 1},
	"security.csp_violation":               {2004, "Detection Finding", 1},
	"security.browser_report":              {2004, "Detection Finding", 1},
	"security.security_id_invalid":         {2004, "Detection Finding", 1},
	"security.private_key_exported":        {6001, "Web Resources Activity", 7},
	"security.report_exported":             {6001, "Web Resources Activity", 7},
	"security.installation_secret_rotated": {3004, "Entity Management", 3},
	"security.cookie_signing_key_rotated":  {3004, "Entity Management", 3},
	"security.encryption_key_rotated":      {3004, "Entity Management", 3},
	"config.updated":                       {3004, "Entity Management", 3},
	"config.file_changed":                  {1001, "File System Activity", 3},
	"config.reload_rejected":               {6008, "Application Error", 1},
	"config.secret_generated":              {3004, "Entity Management", 1},
	"config.ssl_expired":                   {2004, "Detection Finding", 1},
	"server.started":                       {6002, "Application Lifecycle", 3},
	"server.stopped":                       {6002, "Application Lifecycle", 4},
	"server.updated":                       {6002, "Application Lifecycle", 8},
	"server.maintenance_entered":           {6002, "Application Lifecycle", 99},
	"server.maintenance_exited":            {6002, "Application Lifecycle", 99},
	"db.degraded":                          {6008, "Application Error", 1},
	"db.sync_conflict":                     {6008, "Application Error", 1},
	"db.recovered":                         {6002, "Application Lifecycle", 99},
	"server.self_healing_exhausted":        {6008, "Application Error", 1},
	"scheduler.task_run":                   {1006, "Scheduled Job Activity", 6},
	"scheduler.task_manual_run":            {1006, "Scheduled Job Activity", 6},
	"scheduler.task_failed":                {1006, "Scheduled Job Activity", 6},
	"backup.created":                       {1001, "File System Activity", 1},
	"backup.failed":                        {1001, "File System Activity", 1},
	"backup.daily_updated":                 {1001, "File System Activity", 1},
	"backup.skipped_disk_full":             {1001, "File System Activity", 1},
	"backup.restored":                      {1001, "File System Activity", 3},
	"backup.deleted":                       {1001, "File System Activity", 4},
	"backup.delete_rejected":               {1001, "File System Activity", 4},
	"backup.retention_cleanup":             {1001, "File System Activity", 4},
	"backup.verification_failed":           {1001, "File System Activity", 2},
	"update.rollback_failed":               {6008, "Application Error", 1},
	"security.decrypt_failed":              {6008, "Application Error", 1},
	"audit.mirror_failed":                  {6008, "Application Error", 1},
}

func init() {
	addAuditMappings(3002, "Authentication", 1,
		"admin.login", "user.login", "oidc.login", "ldap.login", "saml.login",
		"admin.login_failed", "user.login_failed", "oidc.login_failed", "ldap.login_failed", "saml.login_failed")
	addAuditMappings(3002, "Authentication", 2,
		"admin.logout", "user.logout", "oidc.logout", "oidc.backchannel_logout", "saml.slo_completed",
		"admin.session_expired", "admin.session_revoked", "oidc.session_revoked", "ldap.session_revoked", "saml.session_revoked")
	addAuditMappings(3002, "Authentication", 99,
		"saml.slo_initiated", "oidc.token_refreshed", "admin.profile_token_adopted")
	addAuditMappings(3001, "Account Change", 1,
		"admin.created", "user.registered", "user.created", "oidc.user_created", "ldap.user_created", "saml.user_created")
	addAuditMappings(3001, "Account Change", 2, "admin.enabled", "user.unsuspended")
	addAuditMappings(3001, "Account Change", 3, "admin.password_changed", "user.password_changed")
	addAuditMappings(3001, "Account Change", 4,
		"user.password_reset_requested", "user.password_reset_completed", "user.password_reset_sent")
	addAuditMappings(3001, "Account Change", 5, "admin.disabled", "user.suspended")
	addAuditMappings(3001, "Account Change", 6, "admin.deleted", "user.deleted", "compliance.data_deletion_completed")
	addAuditMappings(3001, "Account Change", 9, "ldap.bind_locked")
	addAuditMappings(3001, "Account Change", 10, "admin.mfa_enabled", "user.mfa_enabled")
	addAuditMappings(3001, "Account Change", 11, "admin.mfa_disabled", "user.mfa_disabled")
	addAuditMappings(3001, "Account Change", 99,
		"admin.demoted", "admin.restore_verified", "admin.credentials_recovered", "admin.mfa_recovered",
		"admin.passkey_renamed", "user.email_verified", "user.external_username_conflict",
		"user.external_id_migrated", "user.recovery_key_used", "compliance.data_deletion_requested")
	addAuditMappings(3008, "Role Management", 1, "org.role_created")
	addAuditMappings(3008, "Role Management", 2, "org.role_updated")
	addAuditMappings(3008, "Role Management", 3, "org.role_deleted")
	addAuditMappings(3006, "Group Management", 6, "org.created")
	addAuditMappings(3006, "Group Management", 5, "org.deleted")
	addAuditMappings(3006, "Group Management", 3, "org.member_joined")
	addAuditMappings(3006, "Group Management", 4, "org.member_removed", "org.member_left")
	addAuditMappings(3006, "Group Management", 9,
		"org.settings_updated", "org.enabled", "org.disabled", "org.ownership_transferred",
		"org.email_changed", "org.email_preferences_changed", "org.billing_updated")
	addAuditMappings(3006, "Group Management", 99,
		"org.member_invited", "org.creation_code_issued", "org.creation_code_revoked")
	addAuditMappings(3005, "User Access Management", 1,
		"oidc.admin_granted", "ldap.admin_granted", "saml.admin_granted")
	addAuditMappings(3005, "User Access Management", 2,
		"oidc.admin_revoked", "ldap.admin_revoked", "saml.admin_revoked")
	addAuditMappings(3005, "User Access Management", 3, "user.role_changed", "org.role_changed")
	addAuditMappings(3004, "Entity Management", 1,
		"token.created", "org.token_created", "agent.task_created", "config.oidc_provider_added",
		"config.ldap_provider_added", "config.saml_provider_added", "cluster.token_generated", "cluster.api_key_set")
	addAuditMappings(3004, "Entity Management", 2, "token.used", "security.report_viewed")
	addAuditMappings(3004, "Entity Management", 3,
		"config.updated", "config.secret_migrated", "config.secret_changed", "config.secret_replaced",
		"config.headers_auto_tightened", "config.smtp_updated", "config.ssl_updated", "config.tor_address_regenerated",
		"config.branding_updated", "config.oidc_provider_updated", "config.ldap_provider_updated",
		"config.saml_provider_updated", "config.saml_sp_cert_regenerated", "config.admin_groups_updated",
		"token.rotated", "admin.token_regenerated", "agent.signing_key_rotated",
		"security.installation_secret_rotated", "security.cookie_signing_key_rotated", "security.encryption_key_rotated",
		"security.operator_token_regenerated", "security.ip_block_extended", "security.report_updated",
		"cluster.mode_changed", "compliance.consent_updated", "compliance.gpc_honored")
	addAuditMappings(3004, "Entity Management", 4,
		"security.ip_unblocked", "security.ip_allowlist_removed", "config.oidc_provider_removed",
		"config.ldap_provider_removed", "config.saml_provider_removed", "cluster.api_key_removed")
	addAuditMappings(3004, "Entity Management", 6, "cluster.node_joined")
	addAuditMappings(3004, "Entity Management", 7, "cluster.node_removed", "cluster.node_pruned", "cluster.removed_self_cleanup")
	addAuditMappings(3004, "Entity Management", 8, "compliance.standard_enabled")
	addAuditMappings(3004, "Entity Management", 9, "compliance.standard_disabled")
	addAuditMappings(3004, "Entity Management", 10, "agent.shell_opened")
	addAuditMappings(3004, "Entity Management", 11,
		"agent.shell_closed", "token.revoked", "token.expired", "org.token_revoked",
		"agent.signing_key_revoked", "agent.task_cancelled", "cluster.node_failed")
	addAuditMappings(3004, "Entity Management", 99, "agent.task_finished", "email.template_test")
	addAuditMappings(6002, "Application Lifecycle", 5, "server.restart_requested")
	addAuditMappings(6002, "Application Lifecycle", 8, "server.updated", "update.installed")
	addAuditMappings(6002, "Application Lifecycle", 99,
		"db.recovered", "server.ready", "server.restarted", "server.maintenance_entered",
		"server.maintenance_exited", "update.staged", "update.install_skipped", "update.rollback_started", "update.rolled_back")
	addAuditMappings(2004, "Detection Finding", 1,
		"security.rate_limit_exceeded", "security.country_blocked", "security.csrf_failure",
		"security.audit_chain_broken", "security.invalid_token", "security.brute_force_detected",
		"security.suspicious_activity", "security.csp_violation", "security.browser_report",
		"security.security_id_invalid", "webhook.inbound_rejected", "config.ssl_expired")
	addAuditMappings(6001, "Web Resources Activity", 1,
		"compliance.report_generated", "compliance.breach_report_generated")
	addAuditMappings(6001, "Web Resources Activity", 7,
		"log.exported", "security.private_key_exported", "security.report_exported",
		"compliance.data_export_requested", "compliance.data_export_completed")
	addAuditMappings(1006, "Scheduled Job Activity", 6,
		"scheduler.task_run", "scheduler.task_manual_run", "scheduler.task_failed")
	addAuditMappings(1001, "File System Activity", 1,
		"backup.created", "backup.failed", "backup.daily_updated", "backup.skipped_disk_full")
	addAuditMappings(1001, "File System Activity", 3, "backup.restored", "config.file_changed")
	addAuditMappings(1001, "File System Activity", 4,
		"backup.deleted", "backup.delete_rejected", "backup.retention_cleanup")
	addAuditMappings(1001, "File System Activity", 2, "backup.verification_failed")
	addAuditMappings(6008, "Application Error", 1,
		"db.degraded", "db.sync_conflict", "server.self_healing_exhausted", "update.rollback_failed",
		"security.decrypt_failed", "config.reload_rejected", "cluster.secret_version_drift", "audit.mirror_failed")
}

func addAuditMappings(classUID int, className string, activity int, events ...string) {
	for _, event := range events {
		auditEventMapping[event] = auditClassActivity{uid: classUID, name: className, activity: activity}
	}
}

func (m *Manager) formatAuditEvent(evt AuditEvent) string {
	when, err := time.Parse(time.RFC3339Nano, evt.Time)
	if err != nil {
		when = time.Now().UTC()
	}
	if m.audit.format == "cef" {
		return m.formatCEFEvent(evt, when)
	}
	return m.formatOCSFEvent(evt, when)
}

func (m *Manager) formatOCSFEvent(evt AuditEvent, when time.Time) string {
	class := auditEventMapping[evt.Event]
	if class.uid == 0 {
		if ocsfStatusID(evt.Result) == 2 {
			class = auditClassActivity{6008, "Application Error", 1}
		} else {
			class = auditClassActivity{3004, "Entity Management", 99}
		}
	}
	userType := ocsfActorType(evt.Actor.Type)
	user := map[string]any{"type": userType}
	actorID := evt.Actor.ID
	if actorID == "" {
		actorID = evt.Actor.UserID
	}
	if actorID != "" && userType != "system" && userType != "anonymous" {
		user["uid"] = actorID
	}
	metadata := map[string]any{
		"uid": evt.ID, "event_code": evt.Event, "version": "1.10.0",
		"product": map[string]any{"name": m.program, "vendor_name": m.vendorName, "version": m.version},
	}
	unmapped := map[string]any{
		"category": evt.Category, "prev": evt.Prev,
	}
	if len(evt.Details) > 0 {
		unmapped["details"] = evt.Details
	}
	if evt.Source != "" {
		unmapped["source"] = evt.Source
	}
	if evt.Reason != "" {
		unmapped["reason"] = evt.Reason
	}
	if evt.Target != nil {
		unmapped["target"] = map[string]string{"type": evt.Target.Type, "id": evt.Target.ID}
	}
	if nodeID, ok := evt.Details["node_id"].(string); ok && nodeID != "" {
		unmapped["node_id"] = nodeID
	}
	record := map[string]any{
		"class_uid": class.uid, "class_name": class.name, "category_uid": class.uid / 1000,
		"activity_id": class.activity, "type_uid": class.uid*100 + class.activity,
		"time": when.UTC().UnixMilli(), "time_dt": when.UTC().Format("2006-01-02T15:04:05.000Z"),
		"severity_id": ocsfSeverityID(evt.Severity), "status_id": ocsfStatusID(evt.Result),
		"metadata": metadata, "actor": map[string]any{"user": user},
		"service": map[string]string{"name": m.program}, "unmapped": unmapped,
	}
	if class.activity == 99 {
		record["activity_name"] = evt.Event
	}
	if userType != "system" && userType != "anonymous" {
		record["user"] = user
	}
	if evt.Actor.UserAgent != "" && userType != "system" {
		record["http_request"] = map[string]string{"user_agent": evt.Actor.UserAgent}
	}
	if evt.Actor.IP != "" {
		record["src_endpoint"] = map[string]string{"ip": evt.Actor.IP}
	}
	return jsonLine(record)
}

func (m *Manager) formatCEFEvent(evt AuditEvent, when time.Time) string {
	vendor := m.vendorName
	if vendor == "" {
		vendor = m.program
	}
	severity := map[string]int{"info": 3, "warn": 6, "warning": 6, "error": 8, "critical": 10}[strings.ToLower(evt.Severity)]
	if severity == 0 {
		severity = 3
	}
	fields := make([]string, 0, 16)
	add := func(key, value string) {
		fields = append(fields, key+"="+escapeCEFExtension(value))
	}
	add("rt", strconv.FormatInt(when.UTC().UnixMilli(), 10))
	add("externalId", evt.ID)
	add("cat", evt.Category)
	add("outcome", evt.Result)
	add("cs3Label", "actorType")
	add("cs3", ocsfActorType(evt.Actor.Type))
	add("cs1Label", "prev")
	add("cs1", evt.Prev)
	actorID := evt.Actor.ID
	if actorID == "" {
		actorID = evt.Actor.UserID
	}
	actorType := ocsfActorType(evt.Actor.Type)
	if actorID != "" && actorType != "system" && actorType != "anonymous" {
		add("suid", actorID)
	}
	if evt.Target != nil {
		add("duid", evt.Target.ID)
	}
	if evt.Reason != "" {
		add("msg", evt.Reason)
	}
	if evt.Actor.IP != "" {
		add("src", evt.Actor.IP)
	}
	if details, err := json.Marshal(evt.Details); err == nil && string(details) != "null" {
		add("cs2Label", "details")
		add("cs2", string(details))
	}
	return cefLine(vendor, m.program, m.version, evt.Event, evt.Event, severity, strings.Join(fields, " "))
}

func escapeCEFExtension(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "=", `\=`)
	value = strings.ReplaceAll(value, "\r", `\r`)
	return strings.ReplaceAll(value, "\n", `\n`)
}

func ocsfActorType(actor string) string {
	switch actor {
	case "system", "anonymous", "admin", "user":
		return actor
	case "operator":
		return "admin"
	default:
		return "user"
	}
}

func ocsfSeverityID(severity string) int {
	switch strings.ToLower(severity) {
	case "warn", "warning":
		return 3
	case "error":
		return 4
	case "critical":
		return 5
	default:
		return 1
	}
}

func ocsfStatusID(result string) int {
	if strings.EqualFold(result, "failure") || strings.EqualFold(result, "fail") {
		return 2
	}
	return 1
}

func auditRecordPrev(line []byte) string {
	var envelope struct {
		Prev     string `json:"prev"`
		Unmapped struct {
			Prev string `json:"prev"`
		} `json:"unmapped"`
	}
	if json.Unmarshal(line, &envelope) == nil {
		if envelope.Unmapped.Prev != "" {
			return envelope.Unmapped.Prev
		}
		return envelope.Prev
	}
	for _, field := range strings.Fields(string(line)) {
		if value, found := strings.CutPrefix(field, "cs1="); found {
			return value
		}
	}
	return ""
}
