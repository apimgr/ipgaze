package config

import (
	"log/slog"
	"net/url"
	"sort"
	"strings"
)

type libSQLURLResult struct {
	URL              string
	Token            string
	TokenFromURL     bool
	TokenConflict    bool
	RemovedQueryKeys []string
	MalformedQuery   bool
}

func normalizeLibSQLURL(raw, explicitToken string) (libSQLURLResult, bool) {
	result := libSQLURLResult{URL: raw, Token: explicitToken}
	if raw == "" || databaseDriverFromURL(raw) != "libsql" {
		return result, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.RawQuery == "" {
		return result, false
	}
	query, queryErr := url.ParseQuery(parsed.RawQuery)
	result.MalformedQuery = queryErr != nil

	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, alias := range []string{"authtoken", "auth_token", "jwt", "token"} {
		for _, key := range keys {
			if strings.ToLower(key) != alias {
				continue
			}
			for _, value := range query[key] {
				if value == "" {
					continue
				}
				result.TokenFromURL = true
				if explicitToken == "" && result.Token == "" {
					result.Token = value
				} else if explicitToken != "" && explicitToken != value {
					result.TokenConflict = true
				}
				break
			}
		}
	}
	result.RemovedQueryKeys = keys
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	result.URL = parsed.String()
	return result, true
}

func normalizeLoadedLibSQLURL(cfg *AppConfig) {
	if cfg == nil || cfg.Database.NormalizedDriver() != "libsql" {
		return
	}
	result, changed := normalizeLibSQLURL(cfg.Database.URL, cfg.Database.Token)
	if !changed {
		return
	}
	cfg.Database.URL = result.URL
	cfg.Database.Token = result.Token
	logLibSQLURLNormalization(result)
}

func logLibSQLURLNormalization(result libSQLURLResult) {
	if result.MalformedQuery {
		slog.Warn("malformed libSQL URL query parameters removed", "key", "db.url")
	}
	if result.TokenConflict {
		slog.Warn("libSQL URL token ignored because db.token is already set", "key", "db.token")
	}
	keys := make([]string, 0, len(result.RemovedQueryKeys))
	for _, key := range result.RemovedQueryKeys {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt", "token":
		default:
			keys = append(keys, key)
		}
	}
	if len(keys) > 0 {
		slog.Warn("unsupported libSQL URL query parameters removed", "key", "db.url", "parameters", strings.Join(keys, ","))
	}
}
