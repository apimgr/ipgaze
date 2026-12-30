package db

import (
	"database/sql/driver"
	"fmt"
	"regexp"
	"strings"
)

var legacyTableRenamePattern = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+RENAME\s+TO\s+(srv_[a-z_][a-z0-9_]*)\s*;?\s*$`)
var legacyIndexDropPattern = regexp.MustCompile(`(?i)^\s*DROP\s+INDEX\s+([a-z_][a-z0-9_]*)\s*;?\s*$`)

const preserveDatabaseObjectNamesMarker = "/*ipgaze:preserve-identifiers*/"

var tableInfoPattern = regexp.MustCompile(`(?i)^\s*PRAGMA\s+table_info\s*\(\s*["` + "`" + `\[]?([a-z_][a-z0-9_]*)["` + "`" + `\]]?\s*\)\s*;?\s*$`)
var createTablePattern = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s*(\(.*\))\s*;?\s*$`)
var createIndexPattern = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)\s*(\(.*\))(.*)$`)
var alterAddColumnPattern = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+ADD\s+COLUMN\s+([a-z_][a-z0-9_]*)\s+(.+?)\s*;?\s*$`)
var mysqlUpsertPattern = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*\([^)]*\)\s+DO\s+UPDATE\s+SET\s+`)
var mysqlDoNothingPattern = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT(?:\s*\([^)]*\))?\s+DO\s+NOTHING\s*;?\s*$`)
var excludedColumnPattern = regexp.MustCompile(`(?i)excluded\.([a-z_][a-z0-9_]*)`)
var insertPrefixPattern = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+`)
var insertOrIgnorePattern = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+`)
var mssqlTableReferencePattern = regexp.MustCompile(`(?i)(\b(?:FROM|JOIN|UPDATE|INTO|TABLE|ON|REFERENCES)\s+)["` + "`" + `\[]?(srv_[a-z_][a-z0-9_]*)["` + "`" + `\]]?`)
var strftimeDatePattern = regexp.MustCompile(`(?i)strftime\('%Y-%m-%d',\s*([a-z_][a-z0-9_.]*)\)`)
var strftimeTimestampValuePattern = regexp.MustCompile(`(?i)strftime\('%Y-%m-%dT%H:%M:%fZ',\s*([a-z_][a-z0-9_.]*)\)`)
var strftimeTimestampPattern = regexp.MustCompile(`(?i)strftime\('%Y-%m-%dT%H:%M:%fZ'\s*,\s*'now'\)`)
var strftimeUnixPattern = regexp.MustCompile(`(?i)strftime\('%s'\s*,\s*'now'\)`)
var boundedDeletePattern = regexp.MustCompile(`(?is)^\s*DELETE\s+FROM\s+([a-z_][a-z0-9_]*)\s+WHERE\s+([a-z_][a-z0-9_]*)\s+IN\s*\(\s*SELECT\s+([a-z_][a-z0-9_]*)\s+FROM\s+([a-z_][a-z0-9_]*)\s+WHERE\s+(.+?)\s+LIMIT\s+([0-9]+)\s*\)\s*;?\s*$`)
var selectLimitPattern = regexp.MustCompile(`(?is)^(\s*SELECT\s+)(.+?)\s+LIMIT\s+([0-9]+)(\s*;?\s*)$`)
var mssqlInsertPattern = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+(?:["` + "`" + `\[])?([a-z_][a-z0-9_]*)(?:["` + "`" + `\]])?\s*\(`)
var mssqlConflictPattern = regexp.MustCompile(`(?is)^\s*ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+(NOTHING|UPDATE\s+SET\s+(.+?))\s*;?\s*$`)
var mssqlExcludedColumnPattern = regexp.MustCompile(`(?i)excluded\.["` + "`" + `\[]?([a-z_][a-z0-9_]*)["` + "`" + `\]]?`)

var databaseObjectNames = func() map[string]struct{} {
	names := []string{
		"rate_limits", "audit_log", "server_state", "scheduler_tasks", "scheduler_history", "backups",
		"owners", "api_tokens", "app_secrets", "app_secrets_legacy", "pgp_keypairs", "ip_blocks",
		"security_reports", "security_reports_adoption", "security_reports_adopted", "security_pgp_key_metadata", "security_thanks", "captcha_challenges", "token_view_nonces",
		"idx_rate_limits_window", "idx_audit_timestamp", "idx_audit_category", "idx_audit_actor_ip", "idx_audit_target",
		"idx_scheduler_next_run", "idx_scheduler_enabled", "idx_scheduler_history_task", "idx_scheduler_history_started",
		"idx_backups_created", "idx_api_tokens_primary", "idx_api_tokens_linked_name", "idx_api_tokens_hash",
		"idx_api_tokens_prefix", "idx_api_tokens_public_id", "idx_api_tokens_owner", "idx_api_tokens_active", "idx_pgp_keypairs_revoked",
		"idx_ip_blocks_expiry", "idx_security_reports_public", "idx_security_reports_status", "idx_captcha_challenges_expires",
	}
	result := make(map[string]struct{}, len(names))
	for _, name := range names {
		result[name] = struct{}{}
	}
	return result
}()

// DatabaseObjectName maps every standard database table and index to its
// canonical backend name. SQLite names are unchanged; every remote database
// uses the required srv_ prefix.
func DatabaseObjectName(driver, name string) string {
	canonical := strings.TrimSpace(name)
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "libsql", "turso", "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
	default:
		return canonical
	}
	lower := strings.ToLower(canonical)
	if strings.HasPrefix(lower, "srv_") {
		return canonical
	}
	if _, ok := databaseObjectNames[lower]; ok {
		return "srv_" + canonical
	}
	return canonical
}

func mapDriverDatabaseSQL(query, dialect string) string {
	if dialect == "" {
		return query
	}
	preserveNames := strings.Contains(query, preserveDatabaseObjectNamesMarker)
	query = strings.ReplaceAll(query, preserveDatabaseObjectNamesMarker, "")
	if !preserveNames {
		query = mapDatabaseSQL(query, dialect != "sqlite")
	}
	if dialect != "libsql" {
		query = mapSQLiteMetadataQuery(query, dialect)
		query = mapDialectDDL(query, dialect)
		query = mapDialectDML(query, dialect)
		query = mapSQLiteDateFunctions(query, dialect)
		if dialect == "mysql" {
			query = mapMySQLIdentifierQuotes(query)
		}
		if dialect == "mssql" {
			query = mssqlTableReferencePattern.ReplaceAllString(query, `${1}dbo.${2}`)
			query = mapMSSQLReservedIdentifiers(query)
			query = mapMSSQLStringFunctions(query)
		}
	}
	switch dialect {
	case "postgres", "mssql":
		return rewriteSQLPlaceholders(query, dialect)
	default:
		return query
	}
}

func mapMSSQLStringFunctions(query string) string {
	var out strings.Builder
	out.Grow(len(query))
	quote := byte(0)
	lineComment, blockComment := false, false
	for index := 0; index < len(query); index++ {
		current := query[index]
		if lineComment {
			out.WriteByte(current)
			if current == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			out.WriteByte(current)
			if current == '*' && index+1 < len(query) && query[index+1] == '/' {
				out.WriteByte('/')
				index++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			out.WriteByte(current)
			if current == quote {
				if index+1 < len(query) && query[index+1] == quote {
					out.WriteByte(quote)
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '-' && index+1 < len(query) && query[index+1] == '-' {
			out.WriteString("--")
			index++
			lineComment = true
			continue
		}
		if current == '/' && index+1 < len(query) && query[index+1] == '*' {
			out.WriteString("/*")
			index++
			blockComment = true
			continue
		}
		if current == '\'' || current == '"' || current == '`' || current == '[' {
			quote = current
			if current == '[' {
				quote = ']'
			}
			out.WriteByte(current)
			continue
		}
		if isSQLIdentifierStart(current) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			word := query[index:end]
			lookahead := end
			for lookahead < len(query) && (query[lookahead] == ' ' || query[lookahead] == '\t' || query[lookahead] == '\r' || query[lookahead] == '\n') {
				lookahead++
			}
			if lookahead < len(query) && query[lookahead] == '(' {
				switch strings.ToUpper(word) {
				case "SUBSTR":
					out.WriteString("SUBSTRING")
				case "LENGTH":
					out.WriteString("LEN")
				default:
					out.WriteString(word)
				}
			} else {
				out.WriteString(word)
			}
			index = end - 1
			continue
		}
		out.WriteByte(current)
	}
	return out.String()
}

func isSQLIdentifierStart(value byte) bool {
	return value == '_' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

func isSQLIdentifierPart(value byte) bool {
	return isSQLIdentifierStart(value) || value >= '0' && value <= '9'
}

func mapMySQLIdentifierQuotes(query string) string {
	var out strings.Builder
	out.Grow(len(query))
	quote := byte(0)
	lastWord := ""
	lineComment, blockComment := false, false
	for index := 0; index < len(query); index++ {
		current := query[index]
		if lineComment {
			out.WriteByte(current)
			if current == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			out.WriteByte(current)
			if current == '*' && index+1 < len(query) && query[index+1] == '/' {
				out.WriteByte('/')
				index++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			out.WriteByte(current)
			if current == quote {
				if index+1 < len(query) && query[index+1] == quote {
					out.WriteByte(query[index+1])
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '-' && index+1 < len(query) && query[index+1] == '-' {
			out.WriteString("--")
			index++
			lineComment = true
			continue
		}
		if current == '/' && index+1 < len(query) && query[index+1] == '*' {
			out.WriteString("/*")
			index++
			blockComment = true
			continue
		}
		if current == '\'' || current == '`' {
			quote = current
			out.WriteByte(current)
			continue
		}
		if current == '"' || current == '[' {
			close := byte('"')
			if current == '[' {
				close = ']'
			}
			out.WriteByte('`')
			for index++; index < len(query); index++ {
				if query[index] == close {
					if index+1 < len(query) && query[index+1] == close {
						out.WriteString("``")
						index++
						continue
					}
					out.WriteByte('`')
					break
				}
				if query[index] == '`' {
					out.WriteString("``")
				} else {
					out.WriteByte(query[index])
				}
			}
			continue
		}
		if current == '_' || current >= 'a' && current <= 'z' || current >= 'A' && current <= 'Z' {
			end := index + 1
			for end < len(query) {
				part := query[end]
				if part != '_' && (part < 'a' || part > 'z') && (part < 'A' || part > 'Z') && (part < '0' || part > '9') {
					break
				}
				end++
			}
			word := query[index:end]
			if strings.EqualFold(word, "key") && !strings.EqualFold(lastWord, "duplicate") && !strings.EqualFold(lastWord, "primary") {
				out.WriteString("`key`")
			} else {
				out.WriteString(word)
			}
			lastWord = word
			index = end - 1
			continue
		}
		out.WriteByte(current)
	}
	return out.String()
}

func mapMSSQLReservedIdentifiers(query string) string {
	var out strings.Builder
	out.Grow(len(query))
	lastWord := ""
	for index := 0; index < len(query); {
		current := query[index]
		if current == '\'' || current == '"' || current == '[' {
			close := current
			if current == '[' {
				close = ']'
			}
			out.WriteByte(current)
			index++
			for index < len(query) {
				out.WriteByte(query[index])
				if query[index] == close {
					if index+1 < len(query) && query[index+1] == close {
						out.WriteByte(query[index+1])
						index += 2
						continue
					}
					index++
					break
				}
				index++
			}
			continue
		}
		if current == '-' && index+1 < len(query) && query[index+1] == '-' {
			for index < len(query) && query[index] != '\n' {
				out.WriteByte(query[index])
				index++
			}
			continue
		}
		if current == '/' && index+1 < len(query) && query[index+1] == '*' {
			for index+1 < len(query) {
				out.WriteByte(query[index])
				if query[index] == '*' && query[index+1] == '/' {
					out.WriteByte('/')
					index += 2
					break
				}
				index++
			}
			continue
		}
		if current == '_' || current >= 'a' && current <= 'z' || current >= 'A' && current <= 'Z' {
			end := index + 1
			for end < len(query) {
				part := query[end]
				if part != '_' && (part < 'a' || part > 'z') && (part < 'A' || part > 'Z') && (part < '0' || part > '9') {
					break
				}
				end++
			}
			word := query[index:end]
			if strings.EqualFold(word, "key") && !strings.EqualFold(lastWord, "primary") && !strings.EqualFold(lastWord, "foreign") {
				out.WriteString("[key]")
			} else {
				out.WriteString(word)
			}
			lastWord = word
			index = end
			continue
		}
		out.WriteByte(current)
		index++
	}
	return out.String()
}

func mapDialectDML(query, dialect string) string {
	if dialect == "mssql" {
		query = regexp.MustCompile(`(?i)\bTRUE\b`).ReplaceAllString(query, "1")
		query = regexp.MustCompile(`(?i)\bFALSE\b`).ReplaceAllString(query, "0")
	}
	if match := boundedDeletePattern.FindStringSubmatch(query); len(match) == 7 && strings.EqualFold(match[1], match[4]) && strings.EqualFold(match[2], match[3]) {
		switch dialect {
		case "mssql":
			return fmt.Sprintf("DELETE TOP (%s) FROM %s WHERE %s", match[6], match[1], match[5])
		case "mysql":
			return fmt.Sprintf("DELETE FROM %s WHERE %s IN (SELECT %s FROM (SELECT %s FROM %s WHERE %s LIMIT %s) AS ipgaze_batch)", match[1], match[2], match[2], match[3], match[4], match[5], match[6])
		}
	}
	if dialect == "mssql" {
		if match := selectLimitPattern.FindStringSubmatch(query); len(match) == 5 && !strings.Contains(strings.ToUpper(query), " OFFSET ") {
			return match[1] + "TOP (" + match[3] + ") " + strings.TrimSpace(match[2]) + match[4]
		}
	}
	switch dialect {
	case "mysql":
		if insertOrIgnorePattern.MatchString(query) {
			return insertOrIgnorePattern.ReplaceAllString(query, "INSERT IGNORE INTO ")
		}
		if mysqlDoNothingPattern.MatchString(query) {
			query = mysqlDoNothingPattern.ReplaceAllString(query, "")
			return insertPrefixPattern.ReplaceAllString(query, "INSERT IGNORE INTO ")
		}
		if mysqlUpsertPattern.MatchString(query) {
			query = mysqlUpsertPattern.ReplaceAllString(query, " ON DUPLICATE KEY UPDATE ")
			query = excludedColumnPattern.ReplaceAllString(query, "VALUES($1)")
		}
	case "postgres":
		if insertOrIgnorePattern.MatchString(query) {
			query = insertOrIgnorePattern.ReplaceAllString(query, "INSERT INTO ")
			query = strings.TrimSpace(query) + " ON CONFLICT DO NOTHING"
		}
	case "mssql":
		if query, ok := rewriteMSSQLUpsert(query); ok {
			return query
		}
		if query, ok := rewriteMSSQLDoNothing(query); ok {
			return query
		}
		if insertOrIgnorePattern.MatchString(query) {
			query = insertOrIgnorePattern.ReplaceAllString(query, "INSERT INTO ")
			return "BEGIN TRY " + strings.TrimSpace(query) + "; END TRY BEGIN CATCH IF ERROR_NUMBER() NOT IN (2601, 2627) THROW; END CATCH;"
		}
	}
	return query
}

func rewriteMSSQLDoNothing(query string) (string, bool) {
	match := mysqlDoNothingPattern.FindStringIndex(query)
	if match == nil {
		return query, false
	}
	insert := strings.TrimSpace(query[:match[0]])
	if !insertPrefixPattern.MatchString(insert) {
		return query, false
	}
	return "BEGIN TRY " + insert + "; END TRY BEGIN CATCH IF ERROR_NUMBER() NOT IN (2601, 2627) THROW; END CATCH;", true
}

func rewriteMSSQLUpsert(query string) (string, bool) {
	match := mssqlInsertPattern.FindStringSubmatchIndex(query)
	if len(match) != 4 {
		return query, false
	}
	table := query[match[2]:match[3]]
	position := match[1] - 1
	columns, end, ok := readSQLParenthesized(query, position)
	if !ok {
		return query, false
	}
	remainder := strings.TrimSpace(query[end:])
	if !strings.HasPrefix(strings.ToUpper(remainder), "VALUES") {
		return query, false
	}
	valuesStart := len(query) - len(remainder) + len("VALUES")
	for valuesStart < len(query) && (query[valuesStart] == ' ' || query[valuesStart] == '\t' || query[valuesStart] == '\n' || query[valuesStart] == '\r') {
		valuesStart++
	}
	values, end, ok := readSQLParenthesized(query, valuesStart)
	if !ok {
		return query, false
	}
	conflict := mssqlConflictPattern.FindStringSubmatch(strings.TrimSpace(query[end:]))
	if len(conflict) != 4 {
		return query, false
	}
	columnList := splitSQLTopLevel(columns)
	valueList := splitSQLTopLevel(values)
	keyList := splitSQLTopLevel(conflict[1])
	if len(columnList) == 0 || len(columnList) != len(valueList) || len(keyList) == 0 {
		return query, false
	}
	quotedColumns := make([]string, 0, len(columnList))
	insertValues := make([]string, 0, len(columnList))
	for index, column := range columnList {
		column = normalizeSQLIdentifier(column)
		if !regexp.MustCompile(`(?i)^[a-z_][a-z0-9_]*$`).MatchString(column) {
			return query, false
		}
		quotedColumns = append(quotedColumns, column)
		insertValues = append(insertValues, "source."+column)
		valueList[index] = strings.TrimSpace(valueList[index])
	}
	conditions := make([]string, 0, len(keyList))
	for _, key := range keyList {
		key = normalizeSQLIdentifier(key)
		if !regexp.MustCompile(`(?i)^[a-z_][a-z0-9_]*$`).MatchString(key) {
			return query, false
		}
		conditions = append(conditions, "target."+key+" = source."+key)
	}
	statement := "MERGE INTO " + table + " WITH (HOLDLOCK) AS target USING (VALUES (" + strings.Join(valueList, ", ") + ")) AS source (" + strings.Join(quotedColumns, ", ") + ") ON " + strings.Join(conditions, " AND ")
	if strings.EqualFold(strings.TrimSpace(conflict[2]), "NOTHING") {
		statement += " WHEN NOT MATCHED THEN INSERT (" + strings.Join(quotedColumns, ", ") + ") VALUES (" + strings.Join(insertValues, ", ") + ");"
		return statement, true
	}
	assignments := splitSQLTopLevel(conflict[3])
	updates := make([]string, 0, len(assignments))
	for _, assignment := range assignments {
		parts := strings.SplitN(assignment, "=", 2)
		if len(parts) != 2 {
			return query, false
		}
		column := normalizeSQLIdentifier(parts[0])
		if !regexp.MustCompile(`(?i)^[a-z_][a-z0-9_]*$`).MatchString(column) {
			return query, false
		}
		expression := strings.TrimSpace(parts[1])
		expression = mssqlExcludedColumnPattern.ReplaceAllString(expression, "source.$1")
		expression = regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(table)+`\.`).ReplaceAllString(expression, "target.")
		updates = append(updates, "target."+column+" = "+expression)
	}
	if len(updates) == 0 {
		return query, false
	}
	statement += " WHEN MATCHED THEN UPDATE SET " + strings.Join(updates, ", ") + " WHEN NOT MATCHED THEN INSERT (" + strings.Join(quotedColumns, ", ") + ") VALUES (" + strings.Join(insertValues, ", ") + ");"
	return statement, true
}

func normalizeSQLIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		first, last := value[0], value[len(value)-1]
		if (first == '"' && last == '"') || (first == '`' && last == '`') || (first == '[' && last == ']') {
			value = value[1 : len(value)-1]
		}
	}
	return value
}

func readSQLParenthesized(query string, start int) (string, int, bool) {
	if start >= len(query) || query[start] != '(' {
		return "", start, false
	}
	depth, quote := 0, byte(0)
	for index := start; index < len(query); index++ {
		current := query[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(query) && query[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' || current == '"' {
			quote = current
			continue
		}
		switch current {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return query[start+1 : index], index + 1, true
			}
		}
	}
	return "", start, false
}

func splitSQLTopLevel(value string) []string {
	parts := make([]string, 0, 4)
	start, depth, quote := 0, 0, byte(0)
	for index := 0; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' || current == '"' {
			quote = current
			continue
		}
		if current == '(' {
			depth++
		} else if current == ')' && depth > 0 {
			depth--
		} else if current == ',' && depth == 0 {
			parts = append(parts, strings.TrimSpace(value[start:index]))
			start = index + 1
		}
	}
	if strings.TrimSpace(value[start:]) != "" {
		parts = append(parts, strings.TrimSpace(value[start:]))
	}
	return parts
}

func mapSQLiteDateFunctions(query, dialect string) string {
	query = strftimeUnixPattern.ReplaceAllString(query, remoteUnixTimestamp(dialect))
	query = strftimeDatePattern.ReplaceAllStringFunc(query, func(match string) string {
		parts := strftimeDatePattern.FindStringSubmatch(match)
		if len(parts) != 2 {
			return match
		}
		switch dialect {
		case "postgres":
			return "TO_CHAR(" + parts[1] + ", 'YYYY-MM-DD')"
		case "mysql":
			return "DATE_FORMAT(" + parts[1] + ", '%Y-%m-%d')"
		case "mssql":
			return "CONVERT(VARCHAR(10), " + parts[1] + ", 23)"
		default:
			return match
		}
	})
	query = strftimeTimestampValuePattern.ReplaceAllStringFunc(query, func(match string) string {
		parts := strftimeTimestampValuePattern.FindStringSubmatch(match)
		if len(parts) != 2 {
			return match
		}
		switch dialect {
		case "postgres":
			return `TO_CHAR(` + parts[1] + ` AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
		case "mysql":
			return `DATE_FORMAT(` + parts[1] + `, '%Y-%m-%dT%H:%i:%s.%fZ')`
		case "mssql":
			return `CONVERT(VARCHAR(23), ` + parts[1] + `, 126) + 'Z'`
		default:
			return match
		}
	})
	return strftimeTimestampPattern.ReplaceAllStringFunc(query, func(match string) string {
		switch dialect {
		case "postgres":
			return `TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
		case "mysql":
			return `DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.%fZ')`
		case "mssql":
			return `CONVERT(VARCHAR(23), SYSUTCDATETIME(), 126) + 'Z'`
		default:
			return match
		}
	})
}

func mapDialectDDL(query, dialect string) string {
	upper := strings.ToUpper(strings.TrimSpace(query))
	if !strings.HasPrefix(upper, "CREATE ") && !strings.HasPrefix(upper, "ALTER TABLE ") && !strings.HasPrefix(upper, "DROP INDEX ") {
		return query
	}
	if dialect == "mysql" {
		if match := createIndexPattern.FindStringSubmatch(query); len(match) == 6 {
			index, table := strings.ToLower(match[2]), match[3]
			switch index {
			case "srv_idx_api_tokens_primary":
				return fmt.Sprintf("CREATE UNIQUE INDEX %s ON %s (active_primary_owner_id)", match[2], table)
			case "srv_idx_api_tokens_linked_name":
				return fmt.Sprintf("CREATE UNIQUE INDEX %s ON %s (active_linked_owner_id, active_linked_name)", match[2], table)
			case "srv_idx_api_tokens_active":
				return fmt.Sprintf("CREATE INDEX %s ON %s (revoked_at)", match[2], table)
			}
		}
	}
	if dialect == "postgres" || dialect == "mysql" {
		query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", remoteAutoIncrement(dialect))
		if dialect == "postgres" {
			query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "BYTEA")
		}
		if dialect == "mysql" {
			query = regexp.MustCompile(`(?i)\bTIMESTAMP\b`).ReplaceAllString(query, "DATETIME")
			query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "LONGBLOB")
			query = strings.ReplaceAll(query, "TEXT PRIMARY KEY", "VARCHAR(255) PRIMARY KEY")
			query = strings.ReplaceAll(query, "TEXT NOT NULL UNIQUE", "VARCHAR(191) NOT NULL UNIQUE")
			query = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+REFERENCES\b`).ReplaceAllString(query, "VARCHAR(255) NOT NULL REFERENCES")
			query = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+DEFAULT\b`).ReplaceAllString(query, "VARCHAR(255) NOT NULL DEFAULT")
			query = regexp.MustCompile(`(?i)\bTEXT\s+DEFAULT\b`).ReplaceAllString(query, "VARCHAR(255) DEFAULT")
		}
		query = strings.ReplaceAll(query, "INTEGER", "BIGINT")
		query = strings.ReplaceAll(query, "strftime('%s', 'now')", remoteUnixTimestamp(dialect))
		if dialect == "postgres" {
			query = strings.ReplaceAll(query, "ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ")
		}
		if dialect == "mysql" {
			if match := createIndexPattern.FindStringSubmatch(query); len(match) == 6 {
				for _, column := range []string{"category", "actor_ip", "target_type", "target_id", "task_id", "token_hash", "token_prefix"} {
					query = regexp.MustCompile(`(?i)\b`+column+`\b`).ReplaceAllString(query, column+"(191)")
				}
			}
			query = strings.ReplaceAll(query, "INDEX IF NOT EXISTS ", "INDEX ")
		}
		return query
	}
	if dialect != "mssql" {
		return query
	}
	query = strings.ReplaceAll(query, "CURRENT_TIMESTAMP", "SYSUTCDATETIME()")
	query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT IDENTITY(1,1) PRIMARY KEY")
	query = strings.ReplaceAll(query, "TEXT PRIMARY KEY", "NVARCHAR(450) PRIMARY KEY")
	query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "VARBINARY(MAX)")
	query = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+UNIQUE\b`).ReplaceAllString(query, "NVARCHAR(450) NOT NULL UNIQUE")
	query = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+REFERENCES\b`).ReplaceAllString(query, "NVARCHAR(450) NOT NULL REFERENCES")
	query = strings.ReplaceAll(query, "INTEGER", "BIGINT")
	query = strings.ReplaceAll(query, "TEXT", "NVARCHAR(MAX)")
	for _, column := range []string{"category", "actor_ip", "target_type", "target_id", "task_id", "token_hash", "token_prefix", "status", "name"} {
		query = regexp.MustCompile(`(?i)(\b`+column+`\s+)NVARCHAR\(MAX\)`).ReplaceAllString(query, "${1}NVARCHAR(450)")
	}
	query = regexp.MustCompile(`(?i)\bBOOLEAN\b`).ReplaceAllString(query, "BIT")
	query = strings.ReplaceAll(query, "TIMESTAMP", "DATETIME2")
	query = strings.ReplaceAll(query, "strftime('%s', 'now')", "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())")
	if match := createTablePattern.FindStringSubmatch(query); len(match) == 3 {
		table := match[1]
		return fmt.Sprintf("IF OBJECT_ID(N'dbo.%s', N'U') IS NULL CREATE TABLE dbo.%s %s", table, table, match[2])
	}
	if match := createIndexPattern.FindStringSubmatch(query); len(match) == 6 {
		unique, index, table := strings.TrimSpace(match[1]), match[2], match[3]
		create := strings.TrimSpace(match[4])
		tail := strings.TrimSpace(match[5])
		uniquePrefix := ""
		if unique != "" {
			uniquePrefix = unique + " "
		}
		return fmt.Sprintf("IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'%s' AND object_id=OBJECT_ID(N'dbo.%s')) CREATE %sINDEX %s ON dbo.%s %s %s", index, table, uniquePrefix, index, table, create, tail)
	}
	if match := alterAddColumnPattern.FindStringSubmatch(query); len(match) == 4 {
		return fmt.Sprintf("IF COL_LENGTH(N'dbo.%s', N'%s') IS NULL ALTER TABLE dbo.%s ADD %s %s", match[1], match[2], match[1], match[2], match[3])
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "ALTER TABLE ") && strings.Contains(strings.ToUpper(query), " RENAME COLUMN ") {
		fields := strings.Fields(strings.TrimSpace(query))
		if len(fields) == 8 {
			return fmt.Sprintf("EXEC sp_rename N'dbo.%s.%s', N'%s', N'COLUMN'", fields[2], fields[5], fields[7])
		}
	}
	if match := legacyTableRenamePattern.FindStringSubmatch(query); len(match) == 3 {
		return fmt.Sprintf("EXEC sp_rename N'dbo.%s', N'%s'", match[1], match[2])
	}
	if legacyIndexDropPattern.MatchString(query) {
		return "SELECT 1"
	}
	return query
}

func remoteAutoIncrement(dialect string) string {
	if dialect == "postgres" {
		return "BIGSERIAL PRIMARY KEY"
	}
	return "BIGINT AUTO_INCREMENT PRIMARY KEY"
}

func remoteUnixTimestamp(dialect string) string {
	if dialect == "postgres" {
		return "EXTRACT(EPOCH FROM NOW())::bigint"
	}
	return "UNIX_TIMESTAMP()"
}

func mapSQLiteMetadataQuery(query, dialect string) string {
	trimmed := strings.TrimSpace(query)
	lower := strings.ToLower(trimmed)
	if match := tableInfoPattern.FindStringSubmatch(trimmed); len(match) == 2 {
		table := strings.ToLower(match[1])
		switch dialect {
		case "postgres":
			return fmt.Sprintf(`SELECT ordinal_position - 1, column_name, data_type, CASE WHEN is_nullable='NO' THEN 1 ELSE 0 END, column_default, CASE WHEN EXISTS (SELECT 1 FROM information_schema.key_column_usage k WHERE k.table_schema=c.table_schema AND k.table_name=c.table_name AND k.column_name=c.column_name AND k.constraint_name IN (SELECT constraint_name FROM information_schema.table_constraints WHERE table_schema=c.table_schema AND table_name=c.table_name AND constraint_type='PRIMARY KEY')) THEN 1 ELSE 0 END FROM information_schema.columns c WHERE table_schema=current_schema() AND table_name='%s' ORDER BY ordinal_position`, table)
		case "mysql":
			return fmt.Sprintf(`SELECT ordinal_position - 1, column_name, data_type, CASE WHEN is_nullable='NO' THEN 1 ELSE 0 END, column_default, CASE WHEN column_key='PRI' THEN 1 ELSE 0 END FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='%s' ORDER BY ordinal_position`, table)
		case "mssql":
			return fmt.Sprintf(`SELECT c.column_id - 1, c.name, t.name, CAST(1 - c.is_nullable AS INT), dc.definition, CASE WHEN pk.column_id IS NULL THEN 0 ELSE 1 END FROM sys.columns c JOIN sys.types t ON c.user_type_id=t.user_type_id LEFT JOIN sys.default_constraints dc ON c.default_object_id=dc.object_id LEFT JOIN (SELECT ic.object_id, ic.column_id FROM sys.indexes i JOIN sys.index_columns ic ON i.object_id=ic.object_id AND i.index_id=ic.index_id WHERE i.is_primary_key=1) pk ON pk.object_id=c.object_id AND pk.column_id=c.column_id WHERE c.object_id=OBJECT_ID(N'dbo.%s') ORDER BY c.column_id`, table)
		}
	}
	if strings.Contains(lower, "from sqlite_master") {
		if strings.Contains(lower, "type in ('table','index')") || strings.Contains(lower, "type in ('table', 'index')") {
			switch dialect {
			case "postgres":
				return `SELECT table_name AS name FROM information_schema.tables WHERE table_schema=current_schema() UNION SELECT indexname AS name FROM pg_indexes WHERE schemaname=current_schema()`
			case "mysql":
				return `SELECT table_name AS name FROM information_schema.tables WHERE table_schema=DATABASE() UNION SELECT DISTINCT index_name AS name FROM information_schema.statistics WHERE table_schema=DATABASE()`
			case "mssql":
				return `SELECT name FROM sys.tables WHERE schema_id=SCHEMA_ID('dbo') UNION SELECT name FROM sys.indexes WHERE name IS NOT NULL AND object_id IN (SELECT object_id FROM sys.tables WHERE schema_id=SCHEMA_ID('dbo'))`
			}
		}
		if strings.Contains(lower, "type='table'") || strings.Contains(lower, "type = 'table'") {
			switch dialect {
			case "postgres":
				return `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?`
			case "mysql":
				return `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`
			case "mssql":
				return `SELECT COUNT(*) FROM sys.tables WHERE schema_id=SCHEMA_ID('dbo') AND name=?`
			}
		}
	}
	if strings.EqualFold(trimmed, "PRAGMA integrity_check") {
		return `SELECT 'ok'`
	}
	return query
}

func rewriteSQLPlaceholders(query, dialect string) string {
	var out strings.Builder
	out.Grow(len(query) + 16)
	quote, closeQuote := byte(0), byte(0)
	lineComment, blockComment := false, false
	index := 0
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if lineComment {
			out.WriteByte(ch)
			if ch == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			out.WriteByte(ch)
			if ch == '*' && i+1 < len(query) && query[i+1] == '/' {
				out.WriteByte('/')
				i++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			out.WriteByte(ch)
			if ch == closeQuote {
				if i+1 < len(query) && query[i+1] == quote {
					out.WriteByte(query[i+1])
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		if ch == '-' && i+1 < len(query) && query[i+1] == '-' {
			out.WriteString("--")
			i++
			lineComment = true
			continue
		}
		if ch == '/' && i+1 < len(query) && query[i+1] == '*' {
			out.WriteString("/*")
			i++
			blockComment = true
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' || ch == '[' {
			quote = ch
			closeQuote = ch
			if ch == '[' {
				closeQuote = ']'
			}
			out.WriteByte(ch)
			continue
		}
		if ch == '?' {
			index++
			switch dialect {
			case "postgres":
				fmt.Fprintf(&out, "$%d", index)
			case "mssql":
				fmt.Fprintf(&out, "@p%d", index)
			}
			if dialect != "postgres" && dialect != "mssql" {
				out.WriteByte(ch)
			}
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func mapDatabaseSQL(query string, remote bool) string {
	if !remote || query == "" {
		return query
	}
	if matches := legacyTableRenamePattern.FindStringSubmatch(query); len(matches) == 3 {
		legacy := strings.ToLower(matches[1])
		if _, ok := databaseObjectNames[legacy]; ok && DatabaseObjectName("libsql", matches[1]) == matches[2] {
			return query
		}
	}
	if matches := legacyIndexDropPattern.FindStringSubmatch(query); len(matches) == 2 {
		legacy := strings.ToLower(matches[1])
		if strings.HasPrefix(legacy, "idx_") {
			if _, ok := databaseObjectNames[legacy]; ok {
				return query
			}
		}
	}
	var out strings.Builder
	out.Grow(len(query) + 32)
	for i := 0; i < len(query); {
		ch := query[i]
		if ch == '\'' {
			start := i
			i++
			for i < len(query) {
				if query[i] == '\'' {
					i++
					if i < len(query) && query[i] == '\'' {
						i++
						continue
					}
					break
				}
				i++
			}
			out.WriteString(query[start:i])
			continue
		}
		if ch == '-' && i+1 < len(query) && query[i+1] == '-' {
			start := i
			for i < len(query) && query[i] != '\n' {
				i++
			}
			out.WriteString(query[start:i])
			continue
		}
		if ch == '/' && i+1 < len(query) && query[i+1] == '*' {
			start := i
			i += 2
			for i+1 < len(query) && (query[i] != '*' || query[i+1] != '/') {
				i++
			}
			if i+1 < len(query) {
				i += 2
			}
			out.WriteString(query[start:i])
			continue
		}
		if ch == '"' || ch == '`' || ch == '[' {
			close := ch
			if ch == '[' {
				close = ']'
			}
			start := i
			i++
			nameStart := i
			for i < len(query) && query[i] != close {
				i++
			}
			name := query[nameStart:i]
			if i < len(query) {
				i++
			}
			out.WriteByte(ch)
			out.WriteString(DatabaseObjectName("libsql", name))
			if i > start && query[i-1] == close {
				out.WriteByte(close)
			}
			continue
		}
		if isSQLWordStart(ch) {
			start := i
			i++
			for i < len(query) && isSQLWordPart(query[i]) {
				i++
			}
			out.WriteString(DatabaseObjectName("libsql", query[start:i]))
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func mapDatabaseArgs(query string, args []driver.NamedValue, remote bool) []driver.NamedValue {
	lowerQuery := strings.ToLower(query)
	if !remote || !strings.Contains(lowerQuery, "sqlite_master") && !strings.Contains(lowerQuery, "information_schema.tables") && !strings.Contains(lowerQuery, "sys.tables") {
		return args
	}
	mapped := append([]driver.NamedValue(nil), args...)
	for i := range mapped {
		if name, ok := mapped[i].Value.(string); ok {
			mapped[i].Value = DatabaseObjectName("libsql", name)
		}
	}
	return mapped
}

func isSQLWordStart(ch byte) bool {
	return ch == '_' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
}

func isSQLWordPart(ch byte) bool {
	return isSQLWordStart(ch) || ch >= '0' && ch <= '9'
}
