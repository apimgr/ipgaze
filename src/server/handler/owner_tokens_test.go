package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/security"
)

func TestFormatOwnerTokenTimeUsesLocaleAndServerZone(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	value := time.Date(2024, time.December, 31, 23, 0, 0, 0, time.UTC)
	if got, want := formatOwnerTokenTime(value.Unix(), "de"), "31.12.2024"; got != want {
		t.Errorf("formatOwnerTokenTime() = %q, want %q", got, want)
	}
}

func TestHeadDoesNotConsumeOwnerTokenViewCookie(t *testing.T) {
	handler := &PagesHandler{}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodHead, "/server/preferences/tokens", nil)
	request.AddCookie(&http.Cookie{Name: ownerTokenViewCookieName, Value: "primary"})

	if card := handler.consumeOwnerTokenViewCookie(recorder, request); card != "" {
		t.Fatalf("HEAD exposed one-time token card %q", card)
	}
	if cookies := recorder.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("HEAD mutated token cookies: %v", cookies)
	}
}

func TestPrimaryBearerAuthInternalFailureUsesServerErrorCode(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	response := httptest.NewRecorder()

	writePrimaryBearerAuthError(response, request, errors.New("database unavailable"))

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusInternalServerError)
	}
	var envelope APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if envelope.Error != "SERVER_ERROR" {
		t.Errorf("error code = %q, want SERVER_ERROR", envelope.Error)
	}
}

func TestPrimaryBearerAuthUnknownTokenUsesTokenInvalidCode(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	request.Header.Set("Authorization", "Bearer own_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	response := httptest.NewRecorder()
	writePrimaryBearerAuthError(response, request, sql.ErrNoRows)
	var envelope APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if response.Code != http.StatusUnauthorized || envelope.Error != "TOKEN_INVALID" {
		t.Fatalf("response = %d %#v, want 401 TOKEN_INVALID", response.Code, envelope)
	}
}

func TestLinkedTokenRevealRendersOnlyItsLinkedCard(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	_, err = database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'read-write',
			name TEXT,
			token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER,
			expires_at INTEGER,
			revoked_at INTEGER
		);`)
	if err != nil {
		t.Fatal(err)
	}

	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	primary, primaryToken, err := handler.createPrimaryToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const linkedToken = "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	linkedID := uuid.Must(uuid.NewV7())
	_, err = database.Exec(`INSERT INTO api_tokens(id, owner_id, kind, name, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES(?, ?, 'linked', 'automation', 'read', 'linked-hash', 'own_01234567', 'RSTV', 'encrypted')`, linkedID, primary.OwnerID)
	if err != nil {
		t.Fatal(err)
	}

	var rendered OwnerTokensPageData
	handler.Render = func(_ http.ResponseWriter, _ *http.Request, _ string, data interface{}) error {
		rendered = data.(OwnerTokensPageData)
		return nil
	}
	request := httptest.NewRequest("GET", "/server/preferences/tokens", nil)
	request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: primaryToken})
	response := httptest.NewRecorder()
	handler.renderOwnerTokensPageState(response, request, linkedToken, "", "revealed", linkedID.String(), "", "")

	if rendered.RevealToken != linkedToken || rendered.RevealTokenID != linkedID.String() {
		t.Fatalf("linked reveal state = token %q, id %s; want linked card %s", rendered.RevealToken, rendered.RevealTokenID, linkedID)
	}
	if rendered.PrimaryMasked != maskOwnerTokenSuffix(primary.Last4) {
		t.Fatalf("primary token = %q; want masked primary %q", rendered.PrimaryMasked, maskOwnerTokenSuffix(primary.Last4))
	}
	if len(rendered.LinkedTokens) != 1 || rendered.LinkedTokens[0].Status != "active" || rendered.LinkedTokens[0].Scope != OwnerTokenScopeRead {
		t.Fatalf("linked token list = %#v; want one active token", rendered.LinkedTokens)
	}
	if _, err := uuid.Parse(rendered.LinkedTokens[0].ID); err != nil {
		t.Fatalf("linked token public ID is not a UUID: %q", rendered.LinkedTokens[0].ID)
	}
}

func TestOwnerTokenViewCookieRevealsStoredTokenOnce(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	_, err = database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL,
			scope TEXT NOT NULL, name TEXT, token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER, expires_at INTEGER, revoked_at INTEGER
		);
		CREATE TABLE app_secrets(name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		CREATE TABLE token_view_nonces(nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);`)
	if err != nil {
		t.Fatal(err)
	}
	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	_, token, err := handler.createPrimaryToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/reveal", nil)
	if err := handler.setOwnerTokenViewCookie(post, request, "primary"); err != nil {
		t.Fatal(err)
	}
	cookies := post.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != ownerTokenViewCookieName || strings.Contains(cookies[0].Value, token) {
		t.Fatalf("token view cookie = %#v, want a signed card reference", cookies)
	}
	if bytes.Contains([]byte(cookies[0].Value), []byte(token)) {
		t.Fatal("token view cookie contains the raw token")
	}
	var rendered OwnerTokensPageData
	handler.Render = func(_ http.ResponseWriter, _ *http.Request, _ string, data interface{}) error {
		rendered = data.(OwnerTokensPageData)
		return nil
	}
	get := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens?status=revealed", nil)
	get.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: token})
	get.AddCookie(cookies[0])
	response := httptest.NewRecorder()
	handler.ServerPreferencesTokensHandler(response, get)
	if rendered.RevealToken != token || rendered.TokenAction != "revealed" {
		t.Fatalf("redirected page reveal = %q (%q), want one-time token", rendered.RevealToken, rendered.TokenAction)
	}
	if len(response.Result().Cookies()) == 0 || response.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("flash cookie was not cleared after the redirected page load")
	}
	rendered = OwnerTokensPageData{}
	replay := httptest.NewRecorder()
	handler.ServerPreferencesTokensHandler(replay, get)
	if rendered.RevealToken != "" {
		t.Fatal("replayed token view cookie revealed the token again")
	}
}

func TestTokenManagementPageRejectsJSONBeforeConsumingViewCookie(t *testing.T) {
	handler := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: ownerTokenViewCookieName, Value: "primary"})
	recorder := httptest.NewRecorder()
	handler.ServerPreferencesTokensHandler(recorder, req)
	if recorder.Code != http.StatusNotAcceptable {
		t.Fatalf("status = %d, want 406", recorder.Code)
	}
	var response APIResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.OK || response.Error != "NOT_ACCEPTABLE" {
		t.Fatalf("response = %+v, want canonical NOT_ACCEPTABLE error", response)
	}
	if len(recorder.Result().Cookies()) != 0 {
		t.Fatalf("JSON rejection consumed or rewrote one-time view cookie: %v", recorder.Result().Cookies())
	}
}

func TestSecurityReportStatusPageRejectsJSONWithoutConsumingToken(t *testing.T) {
	handler := newTestPagesHandler()
	req := httptest.NewRequest(http.MethodGet, "/server/security/report/tracking-id?token=secret", nil)
	req.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServerSecurityReportHandler(recorder, req, "tracking-id")
	if recorder.Code != http.StatusNotAcceptable {
		t.Fatalf("status = %d, want 406", recorder.Code)
	}
	var response APIResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.OK || response.Error != "NOT_ACCEPTABLE" || strings.Contains(recorder.Body.String(), "secret") {
		t.Fatalf("response = %s, want safe canonical NOT_ACCEPTABLE envelope", recorder.Body.String())
	}
}

func TestRestorePrimaryTokenDoesNotChangeTokenOrOwnerRecords(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	_, err = database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL,
			scope TEXT NOT NULL, name TEXT, token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER, expires_at INTEGER, revoked_at INTEGER
		);`)
	if err != nil {
		t.Fatal(err)
	}
	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	identity, token, err := handler.createPrimaryToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	var tokenHash string
	var tokenExpiry sql.NullInt64
	var lastUsed sql.NullInt64
	var ownerLastSeen sql.NullInt64
	if err := database.QueryRow(`SELECT token_hash, expires_at, last_used_at FROM api_tokens WHERE id = ?`, identity.TokenID).Scan(&tokenHash, &tokenExpiry, &lastUsed); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT last_seen_at FROM owners WHERE id = ?`, identity.OwnerID).Scan(&ownerLastSeen); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(url.Values{"token": {token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServerPreferencesTokenRestoreHandler(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("restore status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	var restoredCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == OwnerTokenCookieName {
			restoredCookie = cookie
		}
	}
	if restoredCookie == nil || restoredCookie.Value != token {
		t.Fatalf("restored owner cookie = %#v, want the existing primary token", restoredCookie)
	}

	var afterHash string
	var afterExpiry sql.NullInt64
	var afterLastUsed sql.NullInt64
	var afterOwnerLastSeen sql.NullInt64
	if err := database.QueryRow(`SELECT token_hash, expires_at, last_used_at FROM api_tokens WHERE id = ?`, identity.TokenID).Scan(&afterHash, &afterExpiry, &afterLastUsed); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT last_seen_at FROM owners WHERE id = ?`, identity.OwnerID).Scan(&afterOwnerLastSeen); err != nil {
		t.Fatal(err)
	}
	if afterHash != tokenHash || afterExpiry != tokenExpiry || afterLastUsed != lastUsed || afterOwnerLastSeen != ownerLastSeen {
		t.Fatalf("restore changed token or owner records: token hash/expiry/last-used %q/%#v/%#v -> %q/%#v/%#v; owner last-seen %#v -> %#v", tokenHash, tokenExpiry, lastUsed, afterHash, afterExpiry, afterLastUsed, ownerLastSeen, afterOwnerLastSeen)
	}
}

func TestRestorePrimaryTokenTrimsOuterWhitespace(t *testing.T) {
	handler := newTestPagesHandler()
	const token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	handler.ValidateOperatorToken = func(candidate string) bool { return candidate == token }
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(url.Values{"token": {" " + token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServerPreferencesTokenRestoreHandler(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("restore status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	if got := response.Header().Get("Location"); got != "/server/preferences/tokens?status=restored" {
		t.Fatalf("restore redirect = %q, want restored-token destination", got)
	}
	found := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == OwnerTokenCookieName {
			found = true
		}
	}
	if !found {
		t.Fatal("whitespace-padded token did not restore the owner cookie")
	}
}

func TestRestoreOperatorTokenUsesSystemOwnerWithoutDatabaseToken(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL,
			scope TEXT NOT NULL, name TEXT, token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER, expires_at INTEGER, revoked_at INTEGER
		);
		INSERT INTO owners(id) VALUES('system');`); err != nil {
		t.Fatal(err)
	}
	const operatorToken = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	handler := newTestPagesHandler()
	handler.DB = database
	handler.ValidateOperatorToken = func(token string) bool { return token == operatorToken }

	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(url.Values{"token": {operatorToken}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServerPreferencesTokenRestoreHandler(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("operator restore status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	var restoredCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == OwnerTokenCookieName {
			restoredCookie = cookie
		}
	}
	if restoredCookie == nil || restoredCookie.Value != operatorToken || !restoredCookie.HttpOnly {
		t.Fatalf("operator owner cookie = %#v, want HttpOnly cookie with configured token", restoredCookie)
	}
	var tokenRows int
	if err := database.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id = 'system'`).Scan(&tokenRows); err != nil {
		t.Fatal(err)
	}
	if tokenRows != 0 {
		t.Fatalf("operator restore created %d API token rows, want none", tokenRows)
	}
	identity, err := handler.validatePrimaryToken(request.Context(), operatorToken)
	if err != nil || identity.OwnerID != "system" || identity.Kind != "primary" || identity.Scope != OwnerTokenScopeGlobal {
		t.Fatalf("operator identity = %#v, %v; want system primary with global scope", identity, err)
	}
	if masked := maskOwnerToken(identity); !strings.HasPrefix(masked, "adm_") || !strings.HasSuffix(masked, identity.Last4) {
		t.Fatalf("operator mask = %q, want adm_ mask ending in %q", masked, identity.Last4)
	}
	withoutDatabase := newTestPagesHandler()
	withoutDatabase.ValidateOperatorToken = handler.ValidateOperatorToken
	databaseFreeRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(url.Values{"token": {operatorToken}}.Encode()))
	databaseFreeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	databaseFreeResponse := httptest.NewRecorder()
	withoutDatabase.ServerPreferencesTokenRestoreHandler(databaseFreeResponse, databaseFreeRequest)
	if databaseFreeResponse.Code != http.StatusSeeOther {
		t.Fatalf("database-free operator restore status = %d, want %d", databaseFreeResponse.Code, http.StatusSeeOther)
	}
	if cookies := databaseFreeResponse.Result().Cookies(); len(cookies) == 0 || cookies[0].Name != OwnerTokenCookieName || cookies[0].Value != operatorToken {
		t.Fatalf("database-free operator restore cookies = %#v, want operator owner cookie", cookies)
	}
}

func TestSystemOwnerLinkedTokenValidatesForOwnerActions(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL,
			scope TEXT NOT NULL, name TEXT, token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER, expires_at INTEGER, revoked_at INTEGER
		);
		INSERT INTO owners(id) VALUES('system');`); err != nil {
		t.Fatal(err)
	}
	const linkedToken = "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	const operatorToken = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	handler.ValidateOperatorToken = func(token string) bool { return token == operatorToken }
	key, err := handler.ownerTokenKey()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := security.EncryptWithSecret(key, []byte(linkedToken), ownerTokenEncryptionInfo)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(linkedToken))
	if _, err := database.Exec(`INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES('system-linked', 'system', 'linked', 'read-write', ?, ?, 'RSTV', ?)`, hex.EncodeToString(digest[:]), ownerTokenPrefix(linkedToken), base64.StdEncoding.EncodeToString(encrypted)); err != nil {
		t.Fatal(err)
	}
	identity, err := handler.validateOwnerBearer(context.Background(), linkedToken)
	if err != nil || identity.OwnerID != "system" || identity.Kind != "linked" || identity.Scope != OwnerTokenScopeReadWrite {
		t.Fatalf("system linked identity = %#v, %v", identity, err)
	}
	if _, err := handler.validatePrimaryToken(context.Background(), linkedToken); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("system linked token restored a primary identity: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: operatorToken})
	if _, err := handler.ownerTokenForView(request, "primary"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("operator primary token was revealable: %v", err)
	}
	if revealed, err := handler.ownerTokenForView(request, "system-linked"); err != nil || revealed != linkedToken {
		t.Fatalf("operator linked-token reveal = %q, %v", revealed, err)
	}
}

func TestHeadBearerValidationDoesNotUpdateTokenUsage(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	_, err = database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL,
			scope TEXT NOT NULL, name TEXT, token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER, expires_at INTEGER, revoked_at INTEGER
		);`)
	if err != nil {
		t.Fatal(err)
	}
	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	identity, token, err := handler.createPrimaryToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodHead, "/api/v1/server/preferences/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	if validated, err := handler.validatePrimaryBearer(request); err != nil || validated.TokenID != identity.TokenID {
		t.Fatalf("HEAD token validation = %#v, %v", validated, err)
	}
	var lastUsed sql.NullInt64
	if err := database.QueryRow(`SELECT last_used_at FROM api_tokens WHERE id = ?`, identity.TokenID).Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if lastUsed.Valid {
		t.Fatalf("HEAD updated token last_used_at to %d", lastUsed.Int64)
	}
}

func TestOwnerTokenCookieMatchesIdeaAndI2PTransport(t *testing.T) {
	if OwnerTokenCookieName != "ipgaze_owner_token_qzmtkvha" {
		t.Fatalf("owner cookie name = %q, want IDEA.md name", OwnerTokenCookieName)
	}
	handler := newTestPagesHandler()
	handler.Trust.SetI2PAddress("ipgazeexample.b32.i2p")
	for _, test := range []struct {
		name       string
		host       string
		wantSecure bool
	}{
		{name: "clearnet", host: "ifcfg.us", wantSecure: true},
		{name: "I2P", host: "ipgazeexample.b32.i2p", wantSecure: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/", nil)
			response := httptest.NewRecorder()
			handler.setOwnerTokenCookie(response, request, "own_0123456789ABCDEFGHIJKLMNOPQRSTUV")
			cookies := response.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != OwnerTokenCookieName || cookies[0].Secure != test.wantSecure {
				t.Fatalf("owner cookie = %#v; want name %q and Secure=%v", cookies, OwnerTokenCookieName, test.wantSecure)
			}
		})
	}
}

func TestPrimaryTokenBearerDistinguishesLinkedFromInvalidTokens(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	_, err = database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'read-write',
			name TEXT,
			token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER,
			expires_at INTEGER,
			revoked_at INTEGER
		);`)
	if err != nil {
		t.Fatal(err)
	}

	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	primary, primaryToken, err := handler.createPrimaryToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const linkedToken = "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	linkedHash := sha256.Sum256([]byte(linkedToken))
	_, err = database.Exec(`INSERT INTO api_tokens(id, owner_id, kind, name, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES(?, ?, 'linked', 'automation', 'read', ?, ?, ?, 'encrypted')`, uuid.Must(uuid.NewV7()), primary.OwnerID,
		hex.EncodeToString(linkedHash[:]), ownerTokenPrefix(linkedToken), ownerTokenSuffix(linkedToken))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		token      string
		wantStatus int
		wantErr    error
	}{
		{name: "primary", token: primaryToken, wantStatus: http.StatusOK},
		{name: "linked", token: linkedToken, wantStatus: http.StatusForbidden, wantErr: errInsufficientTokenScope},
		{name: "missing", wantStatus: http.StatusUnauthorized, wantErr: sql.ErrNoRows},
		{name: "invalid", token: "own_00000000000000000000000000000000", wantStatus: http.StatusUnauthorized, wantErr: sql.ErrNoRows},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			started := time.Now()
			handler.APIV1ServerTokensListHandler(response, request)
			if elapsed := time.Since(started); elapsed < ownerTokenAuthResponseFloor {
				t.Errorf("%s bearer response took %v, below %v floor", test.name, elapsed, ownerTokenAuthResponseFloor)
			}
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.name == "linked" && response.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
				t.Fatalf("linked token challenge = %q, want insufficient_scope", response.Header().Get("WWW-Authenticate"))
			}
			if test.name == "invalid" {
				var envelope APIResponse
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					t.Fatalf("decode invalid-token response: %v", err)
				}
				if envelope.Error != "TOKEN_INVALID" {
					t.Fatalf("invalid-token error = %q, want TOKEN_INVALID", envelope.Error)
				}
			}
			if test.name == "missing" {
				var envelope APIResponse
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					t.Fatalf("decode missing-token response: %v", err)
				}
				if envelope.Error != "UNAUTHORIZED" {
					t.Fatalf("missing-token error = %q, want UNAUTHORIZED", envelope.Error)
				}
			}
			if test.name == "primary" {
				var envelope struct {
					Data struct {
						Primary   map[string]any   `json:"primary"`
						Linked    []map[string]any `json:"linked"`
						MaxLinked float64          `json:"max_linked"`
					} `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					t.Fatalf("decode token list response: %v", err)
				}
				if envelope.Data.Primary["kind"] != "primary" || envelope.Data.Primary["scope"] != OwnerTokenScopeGlobal || len(envelope.Data.Linked) != 1 || envelope.Data.MaxLinked != 25 {
					t.Fatalf("token list data = %#v, want primary, one linked token, and max_linked 25", envelope.Data)
				}
				if _, ok := envelope.Data.Linked[0]["token_masked"]; !ok {
					t.Fatalf("linked token object lacks token_masked: %#v", envelope.Data.Linked[0])
				}
				if envelope.Data.Linked[0]["scope"] != OwnerTokenScopeRead {
					t.Fatalf("linked token scope = %#v, want read", envelope.Data.Linked[0]["scope"])
				}
			}
			if test.wantErr != nil && !errors.Is(func() error {
				_, err := handler.validatePrimaryBearer(request)
				return err
			}(), test.wantErr) {
				t.Fatalf("primary token validation error does not match %v", test.wantErr)
			}
		})
	}
}

func TestOwnerDeletionContextHasFiveMinuteDeadline(t *testing.T) {
	ctx, cancel := ownerDeletionContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("owner deletion context has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 4*time.Minute+59*time.Second || remaining > 5*time.Minute {
		t.Fatalf("owner deletion deadline has %s remaining, want close to five minutes", remaining)
	}
}

func TestPrimaryTokenRevokeRequiresConfirmationAndDeletesOwner(t *testing.T) {
	database, err := db.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	_, err = database.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, last_seen_at INTEGER);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'read-write',
			name TEXT,
			token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER,
			expires_at INTEGER,
			revoked_at INTEGER
		);`)
	if err != nil {
		t.Fatal(err)
	}

	handler := newTestPagesHandler()
	handler.DB = database
	handler.Config = config.DefaultConfig()
	handler.Config.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	type revokeAudit struct {
		source, ownerID, prefix string
		tokens, resources       int64
	}
	var audits []revokeAudit
	handler.TokenOwnerRevokeLogger = func(_ *http.Request, source, ownerID, prefix string, tokens, resources int64) {
		audits = append(audits, revokeAudit{source: source, ownerID: ownerID, prefix: prefix, tokens: tokens, resources: resources})
	}
	identity, primaryToken, err := handler.createPrimaryToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const linkedToken = "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	linkedHash := sha256.Sum256([]byte(linkedToken))
	_, err = database.Exec(`INSERT INTO api_tokens(id, owner_id, kind, name, scope, token_hash, token_prefix, token_last4, token_enc)
		VALUES(?, ?, 'linked', 'automation', 'read-write', ?, ?, ?, 'encrypted')`, uuid.Must(uuid.NewV7()), identity.OwnerID,
		hex.EncodeToString(linkedHash[:]), ownerTokenPrefix(linkedToken), ownerTokenSuffix(linkedToken))
	if err != nil {
		t.Fatal(err)
	}

	revoke := func(token, confirmation string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]string{"confirm": confirmation})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.APIV1ServerPrimaryTokenRevokeHandler(response, request)
		return response
	}

	invalid := revoke(primaryToken, "xxxx")
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid confirmation status = %d, want %d: %s", invalid.Code, http.StatusUnprocessableEntity, invalid.Body.String())
	}
	var owners, tokens int
	if err := database.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = ?`, identity.OwnerID).Scan(&owners); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id = ?`, identity.OwnerID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if owners != 1 || tokens != 2 {
		t.Fatalf("invalid confirmation changed data: owners=%d tokens=%d, want 1 and 2", owners, tokens)
	}
	if len(audits) != 0 {
		t.Fatalf("invalid confirmation wrote revoke audit events: %#v", audits)
	}

	linked := revoke(linkedToken, identity.Last4)
	if linked.Code != http.StatusForbidden {
		t.Fatalf("linked token revoke status = %d, want %d: %s", linked.Code, http.StatusForbidden, linked.Body.String())
	}
	if len(audits) != 0 {
		t.Fatalf("linked-token attempt wrote revoke audit events: %#v", audits)
	}

	valid := revoke(primaryToken, identity.Last4)
	if valid.Code != http.StatusOK {
		t.Fatalf("valid revoke status = %d, want %d: %s", valid.Code, http.StatusOK, valid.Body.String())
	}
	var response struct {
		Data map[string]int64 `json:"data"`
	}
	if err := json.Unmarshal(valid.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode revoke response: %v", err)
	}
	if response.Data["tokens"] != 2 || response.Data["resources"] != 0 {
		t.Fatalf("revoke counts = %#v, want 2 tokens and 0 resources", response.Data)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM owners WHERE id = ?`, identity.OwnerID).Scan(&owners); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id = ?`, identity.OwnerID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if owners != 0 || tokens != 0 {
		t.Fatalf("successful revoke left data: owners=%d tokens=%d", owners, tokens)
	}
	if len(audits) != 1 || audits[0] != (revokeAudit{source: "api", ownerID: identity.OwnerID, prefix: identity.Prefix, tokens: 2, resources: 0}) {
		t.Fatalf("revoke audit events = %#v, want one owner-scoped API event with deletion counts", audits)
	}
}
