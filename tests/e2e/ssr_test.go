//go:build e2e

// Tier 1 of AI.md PART 28 "Browser E2E Testing": server-side rendering
// correctness, proven with a plain net/http client and no browser at all.
// Every assertion here is about the bytes the server puts on the wire in the
// first response — real domain data, correct status codes, complete document
// head — because an empty shell that JavaScript fills in later is a PART 14
// violation, not a passing page.
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var mcpRequestSequence atomic.Uint64

// assetRefPattern extracts href/src targets from rendered HTML so the suite
// can prove every asset the page references is actually served.
var assetRefPattern = regexp.MustCompile(`(?:href|src)="([^"]+)"`)

// ipInElementPattern pulls the rendered visitor IP out of the landing page's
// dedicated element.
var ipInElementPattern = regexp.MustCompile(`(?s)<code[^>]*id="ip-address"[^>]*>(.*?)</code>`)

// csrfFieldPattern pulls the hidden CSRF token out of a rendered form.
var csrfFieldPattern = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)
var securityIDPattern = regexp.MustCompile(`security_id=([A-Za-z0-9_-]+)`)
var simpleCaptchaQuestionPattern = regexp.MustCompile(`(?s)id="captcha-question"[^>]*>(.*?)</p>`)

func canonicalE2EOrigin() string {
	return strings.Replace(baseURL, "127.0.0.1", "e2e.example.com", 1)
}

func securityReportFormPath(t *testing.T) string {
	t.Helper()
	status, body, _ := getBody(t, "/.well-known/security.txt", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /.well-known/security.txt returned %d, want 200", status)
	}
	match := securityIDPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		contactLines := make([]string, 0, 2)
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "Contact:") {
				contactLines = append(contactLines, regexp.MustCompile(`security_id=[^&[:space:]]+`).ReplaceAllString(line, "security_id=[redacted]"))
			}
		}
		t.Fatalf("security.txt did not publish a usable security_id; Contact lines: %q", contactLines)
	}
	return "/server/contact?security_id=" + url.QueryEscape(match[1]) + "&type=security"
}

func ownerTokenAPICall(t *testing.T, method, path, bearer string, payload any) (int, []byte) {
	t.Helper()
	var body *bytes.Reader
	if payload == nil {
		body = bytes.NewReader(nil)
	} else {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("encoding %s request: %v", path, err)
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, baseURL+path, body)
	if err != nil {
		t.Fatalf("building %s request: %v", path, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", browserUserAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("requesting %s: %v", path, err)
	}
	defer res.Body.Close()
	response, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("reading %s response: %v", path, err)
	}
	return res.StatusCode, response
}

func ownerTokenResponseField(t *testing.T, body []byte, field string) string {
	t.Helper()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("token API response is not JSON: %v", err)
	}
	data := envelope["data"]
	if len(data) == 0 {
		data = body
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("token API data is not an object: %v", err)
	}
	var value string
	if err := json.Unmarshal(result[field], &value); err != nil || value == "" {
		t.Fatalf("token API response has no %q field", field)
	}
	return value
}

func mcpLookupStatus(t *testing.T, token string) int {
	return mcpLookupStatusAt(t, "/api/v1/server/mcp", token)
}

func mcpLookupStatusAt(t *testing.T, path, token string) int {
	t.Helper()
	requestID := strconv.FormatUint(mcpRequestSequence.Add(1), 10)
	requestBody := strings.Replace(`{"jsonrpc":"2.0","id":0,"method":"tools/call","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"v1IpLookup","arguments":{"ip":"8.8.8.8"}}}`, `"id":0`, `"id":`+requestID, 1)
	req, err := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(requestBody))
	if err != nil {
		t.Fatalf("building MCP lookup request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "v1IpLookup")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("calling the MCP lookup tool: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK && token != "" {
		var response struct {
			Error  json.RawMessage `json:"error"`
			Result json.RawMessage `json:"result"`
		}
		if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
			t.Errorf("authenticated MCP response is not JSON-RPC: %v", err)
		} else if len(response.Error) > 0 {
			t.Error("authenticated MCP request returned a JSON-RPC error")
		} else if len(response.Result) == 0 {
			t.Error("authenticated MCP response has neither result nor error")
		} else {
			var result struct {
				IsError bool `json:"isError"`
			}
			if err := json.Unmarshal(response.Result, &result); err != nil {
				t.Errorf("authenticated MCP result is malformed: %v", err)
			} else if result.IsError {
				t.Error("authenticated MCP tool call returned an error result")
			}
		}
		return res.StatusCode
	}
	if res.StatusCode == http.StatusBadRequest {
		body, readErr := io.ReadAll(res.Body)
		if readErr != nil {
			t.Logf("MCP lookup returned %d (could not read response body: %v)", res.StatusCode, readErr)
		} else {
			t.Logf("MCP lookup returned %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	return res.StatusCode
}

func TestSSROwnerTokenIssueAndManagementAPI(t *testing.T) {
	const base = "/api/v1/server/preferences/tokens"
	for _, route := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/server/auth/check", nil},
		{http.MethodGet, base, nil},
		{http.MethodPost, base, map[string]string{"name": "e2e-client", "expires": "7d"}},
		{http.MethodDelete, base + "/primary", map[string]string{"confirm": "0000"}},
		{http.MethodPost, base + "/primary/reveal", nil},
		{http.MethodPost, base + "/primary/rotate", nil},
		{http.MethodDelete, base + "/00000000-0000-7000-8000-000000000000", nil},
		{http.MethodPatch, base + "/00000000-0000-7000-8000-000000000000", map[string]string{"name": "e2e-client"}},
		{http.MethodPost, base + "/00000000-0000-7000-8000-000000000000/reveal", nil},
		{http.MethodPost, base + "/00000000-0000-7000-8000-000000000000/rotate", nil},
	} {
		if status, _ := ownerTokenAPICall(t, route.method, route.path, "", route.body); status != http.StatusUnauthorized {
			t.Errorf("%s %s without a bearer token returned %d, want 401", route.method, route.path, status)
		}
	}
	if status := mcpLookupStatus(t, ""); status != http.StatusUnauthorized {
		t.Errorf("MCP lookup without a token returned %d, want 401", status)
	}
	for _, path := range []string{"/api/mcp", "/mcp"} {
		if status := mcpLookupStatusAt(t, path, ""); status != http.StatusUnauthorized {
			t.Errorf("MCP lookup %s without a token returned %d, want 401", path, status)
		}
	}
	if status := mcpLookupStatus(t, "own_00000000000000000000000000000000"); status != http.StatusUnauthorized {
		t.Errorf("MCP lookup with an unknown owner token returned %d, want 401", status)
	}
	status, body := ownerTokenAPICall(t, http.MethodPost, base+"/primary", "", nil)
	if status != http.StatusCreated {
		t.Fatalf("issuing an anonymous owner token returned %d: %s", status, body)
	}
	primary := ownerTokenResponseField(t, body, "owner_token")
	if status, _ := ownerTokenAPICall(t, http.MethodGet, "/api/v1/server/auth/check", primary, nil); status != http.StatusOK {
		t.Errorf("auth check with primary owner token returned %d, want 200", status)
	}
	status, body = ownerTokenAPICall(t, http.MethodPost, base+"/primary/reveal", primary, nil)
	if status != http.StatusOK || ownerTokenResponseField(t, body, "owner_token") != primary {
		t.Fatalf("revealing the primary token returned %d or a different token: %s", status, body)
	}
	for _, path := range []string{"/api/mcp", "/mcp"} {
		if status := mcpLookupStatusAt(t, path, primary); status != http.StatusOK {
			t.Errorf("MCP lookup %s with primary owner token returned %d, want 200", path, status)
		}
	}
	if status := mcpLookupStatus(t, primary); status != http.StatusOK {
		t.Errorf("MCP lookup with the primary owner token returned %d, want 200", status)
	}
	if status, body := ownerTokenAPICall(t, http.MethodPost, base, primary, map[string]string{"name": "invalid-expiry", "expires": "not-a-duration"}); status != http.StatusUnprocessableEntity {
		t.Errorf("creating a linked token with an invalid expiry returned %d, want 422: %s", status, body)
	}

	status, _ = ownerTokenAPICall(t, http.MethodPost, base+"/primary", primary, nil)
	if status != http.StatusConflict {
		t.Errorf("issuing a second primary token with a valid owner token returned %d, want 409", status)
	}
	status, _ = ownerTokenAPICall(t, http.MethodGet, base, "", nil)
	if status != http.StatusUnauthorized {
		t.Errorf("listing tokens without a bearer token returned %d, want 401", status)
	}
	status, _ = ownerTokenAPICall(t, http.MethodGet, base, primary, nil)
	if status != http.StatusOK {
		t.Fatalf("listing tokens with the primary token returned %d, want 200", status)
	}

	status, body = ownerTokenAPICall(t, http.MethodPost, base, primary, map[string]string{"name": "e2e-client", "expires": "7d"})
	if status != http.StatusCreated {
		t.Fatalf("creating a linked token returned %d: %s", status, body)
	}
	linked := ownerTokenResponseField(t, body, "linked_token")
	linkedID := ownerTokenResponseField(t, body, "id")
	if status := mcpLookupStatus(t, linked); status != http.StatusOK {
		t.Errorf("MCP lookup with a linked owner token returned %d, want 200", status)
	}
	status, _ = ownerTokenAPICall(t, http.MethodGet, base, linked, nil)
	if status != http.StatusForbidden {
		t.Errorf("linked token accessed primary-only token management with status %d, want 403", status)
	}
	status, body = ownerTokenAPICall(t, http.MethodPatch, base+"/"+linkedID, primary, map[string]string{"name": "e2e-client-renamed", "expires": "30d"})
	if status != http.StatusOK || !bytes.Contains(body, []byte("e2e-client-renamed")) {
		t.Fatalf("renaming a linked token returned %d or omitted the new name: %s", status, body)
	}
	status, body = ownerTokenAPICall(t, http.MethodPost, base+"/"+linkedID+"/reveal", primary, nil)
	if status != http.StatusOK || ownerTokenResponseField(t, body, "linked_token") != linked {
		t.Fatalf("revealing the linked token returned %d or a different token: %s", status, body)
	}
	status, body = ownerTokenAPICall(t, http.MethodPost, base+"/"+linkedID+"/rotate", primary, nil)
	if status != http.StatusOK {
		t.Fatalf("rotating the linked token returned %d: %s", status, body)
	}
	rotatedLinked := ownerTokenResponseField(t, body, "linked_token")
	if rotatedLinked == linked {
		t.Fatal("rotating the linked token returned the old credential")
	}
	if status, _ := ownerTokenAPICall(t, http.MethodGet, "/api/v1/server/auth/check", linked, nil); status != http.StatusUnauthorized {
		t.Errorf("old linked token auth check returned %d after rotation, want 401", status)
	}
	if status := mcpLookupStatus(t, linked); status != http.StatusUnauthorized {
		t.Errorf("old linked token remained accepted after rotation (status %d)", status)
	}
	if status := mcpLookupStatus(t, rotatedLinked); status != http.StatusOK {
		t.Errorf("rotated linked token was not accepted (status %d)", status)
	}
	status, _ = ownerTokenAPICall(t, http.MethodGet, base, linked, nil)
	if status != http.StatusUnauthorized {
		t.Errorf("linked token accessed primary-only token management with status %d, want 403", status)
	}
	status, body = ownerTokenAPICall(t, http.MethodPost, base+"/primary/rotate", primary, nil)
	if status != http.StatusOK {
		t.Fatalf("rotating the primary token returned %d: %s", status, body)
	}
	rotatedPrimary := ownerTokenResponseField(t, body, "owner_token")
	if rotatedPrimary == primary {
		t.Fatal("rotating the primary token returned the old credential")
	}
	status, _ = ownerTokenAPICall(t, http.MethodGet, base, primary, nil)
	if status != http.StatusUnauthorized {
		t.Errorf("old primary token remained valid after rotation (status %d)", status)
	}
	status, _ = ownerTokenAPICall(t, http.MethodGet, base, rotatedPrimary, nil)
	if status != http.StatusOK {
		t.Errorf("rotated primary token cannot manage its tokens (status %d)", status)
	}
	if status := mcpLookupStatus(t, rotatedLinked); status != http.StatusOK {
		t.Errorf("rotating the primary token invalidated a linked token (status %d)", status)
	}
	status, body = ownerTokenAPICall(t, http.MethodDelete, base+"/"+linkedID, rotatedPrimary, nil)
	if status != http.StatusOK {
		t.Errorf("revoking the linked token returned %d: %s", status, body)
	}
	if status, _ := ownerTokenAPICall(t, http.MethodGet, "/api/v1/server/auth/check", rotatedLinked, nil); status != http.StatusUnauthorized {
		t.Errorf("revoked linked token auth check returned %d, want 401", status)
	}
	if status := mcpLookupStatus(t, rotatedLinked); status != http.StatusUnauthorized {
		t.Errorf("revoked linked token remained accepted by MCP (status %d)", status)
	}

	pageResponse := browserRequest(t, http.MethodGet, "/server/preferences/tokens", nil)
	page, readErr := io.ReadAll(pageResponse.Body)
	if readErr != nil {
		t.Fatalf("reading restore page: %v", readErr)
	}
	pageResponse.Body.Close()
	csrf := csrfFieldPattern.FindSubmatch(page)
	if csrf == nil {
		t.Fatal("owner-token restore page has no CSRF form token")
	}
	form := url.Values{"csrf_token": {string(csrf[1])}, "token": {rotatedPrimary}}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/server/preferences/token/restore", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("building owner-token restore request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "csrf_token="+string(csrf[1]))
	req.Header.Set("User-Agent", browserUserAgent)
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	restored, err := client.Do(req)
	if err != nil {
		t.Fatalf("restoring the primary owner token: %v", err)
	}
	restored.Body.Close()
	if restored.StatusCode != http.StatusSeeOther {
		t.Fatalf("restoring a valid primary token returned %d, want 303", restored.StatusCode)
	}
	restoredCookie := ""
	for _, cookie := range restored.Cookies() {
		if strings.HasPrefix(cookie.Name, "ipgaze_owner_token_") && cookie.Value == rotatedPrimary {
			restoredCookie = cookie.Name + "=" + cookie.Value
		}
	}
	if restoredCookie == "" {
		t.Fatal("restoring a valid primary token did not set the owner cookie")
	}
	ownedPage, ownedBody, _ := getBody(t, "/server/preferences/tokens", http.Header{"Cookie": []string{restoredCookie}})
	if ownedPage != http.StatusOK || !strings.Contains(ownedBody, "e2e-client-renamed") {
		t.Errorf("restored owner cookie did not unlock the token list (status %d)", ownedPage)
	}
	confirm := rotatedPrimary[len(rotatedPrimary)-4:]
	status, body = ownerTokenAPICall(t, http.MethodDelete, base+"/primary", rotatedPrimary, map[string]string{"confirm": confirm})
	if status != http.StatusOK {
		t.Fatalf("revoking the primary token returned %d: %s", status, body)
	}
	if status, _ := ownerTokenAPICall(t, http.MethodGet, base, rotatedPrimary, nil); status != http.StatusUnauthorized {
		t.Errorf("revoked primary token remained valid for token management (status %d)", status)
	}

	anonymousPageStatus, anonymousPageBody, _ := getBody(t, "/server/preferences/tokens", nil)
	if anonymousPageStatus != http.StatusOK {
		t.Fatalf("anonymous owner-token page returned %d, want 200", anonymousPageStatus)
	}
	mustContain(t, "tokens.html", anonymousPageBody, `action="/server/preferences/token/restore"`, "public restore form")
	if strings.Contains(anonymousPageBody, primary) || strings.Contains(anonymousPageBody, rotatedPrimary) || strings.Contains(anonymousPageBody, rotatedLinked) {
		t.Error("public owner-token page disclosed an API credential without its owner cookie")
	}
}

func TestSSRLandingPageRendersRealIPAndContent(t *testing.T) {
	status, body, header := getBody(t, "/", nil)
	if status != http.StatusOK {
		t.Fatalf("GET / returned %d, want 200", status)
	}
	if ct := header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET / Content-Type is %q, want text/html", ct)
	}

	mustContain(t, "index.html", body, `<html lang="en"`, "landing page <html> lang attribute")
	mustContain(t, "index.html", body, `<meta charset="utf-8"`, "landing page charset meta")
	mustContain(t, "index.html", body, `name="viewport"`, "landing page viewport meta")
	if !regexp.MustCompile(`<title>[^<]+</title>`).MatchString(body) {
		t.Error("landing page has no document title")
	}
	mustContain(t, "index.html", body, "Your public IP</h1>", "landing page h1")
	if strings.Contains(body, "What do we know about this IP address?") {
		t.Error("landing page adds a heading to the untitled lookup-result component")
	}
	mustContain(t, "index.html", body, ">IP Address</th>", "landing page IP table row")

	// The rendered IP must be a real, parseable address present in the very
	// first response — not a placeholder waiting on client-side JavaScript.
	match := ipInElementPattern.FindStringSubmatch(body)
	if match == nil {
		saveArtifact(t, "index.html", []byte(body))
		t.Fatal("landing page has no #ip-address element in the server-rendered HTML")
	}
	rendered := strings.TrimSpace(match[1])
	if net.ParseIP(rendered) == nil {
		saveArtifact(t, "index.html", []byte(body))
		t.Fatalf("#ip-address rendered %q, which is not a valid IP address", rendered)
	}

	// The same request must not be an empty client-rendered shell.
	for _, shell := range []string{`<div id="app"></div>`, `<div id="root"></div>`} {
		if strings.Contains(body, shell) {
			saveArtifact(t, "index.html", []byte(body))
			t.Errorf("landing page contains client-side-only shell %q", shell)
		}
	}
}

func TestSSRLandingPageMatchesJSONForSameVisitor(t *testing.T) {
	_, html, _ := getBody(t, "/", nil)
	match := ipInElementPattern.FindStringSubmatch(html)
	if match == nil {
		t.Fatal("landing page has no #ip-address element")
	}
	renderedIP := strings.TrimSpace(match[1])

	status, body, _ := getBody(t, "/json", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /json returned %d, want 200", status)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("GET /json is not valid JSON: %v", err)
	}
	if payload["ip"] != renderedIP {
		t.Errorf("GET /json reports ip=%v but the HTML page rendered %q", payload["ip"], renderedIP)
	}

	status, plain, _ := getBody(t, "/ip.txt", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /ip.txt returned %d, want 200", status)
	}
	if strings.TrimSpace(plain) != renderedIP {
		t.Errorf("GET /ip.txt returned %q, want %q", strings.TrimSpace(plain), renderedIP)
	}
}

func TestSSRHomepageContentMatchesHomepageAPI(t *testing.T) {
	_, page, _ := getBody(t, "/", nil)
	status, body, _ := getBody(t, "/api/v1/homepage", http.Header{"Accept": []string{"application/json"}})
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/homepage returned %d, want 200", status)
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Sections    []struct {
				ID    string `json:"id"`
				Title string `json:"title"`
				Items []struct {
					Label string `json:"label"`
					URL   string `json:"url"`
				} `json:"items"`
			} `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatalf("decode homepage API response: %v", err)
	}
	if !response.OK {
		t.Fatal("homepage API returned no success envelope")
	}
	if !strings.Contains(page, `class="page-title">`+html.EscapeString(response.Data.Title)+"</h1>") ||
		!strings.Contains(page, `class="page-lead">`+html.EscapeString(response.Data.Description)+"</p>") {
		t.Error("server-rendered homepage title or description differs from the API model")
	}
	for _, section := range response.Data.Sections {
		if !strings.Contains(page, `id="homepage-section-`+section.ID+`"`) || !strings.Contains(page, html.EscapeString(section.Title)) {
			t.Errorf("server-rendered homepage is missing section %q", section.ID)
		}
		for _, item := range section.Items {
			if !strings.Contains(page, `href="`+html.EscapeString(item.URL)+`"`) || !strings.Contains(page, html.EscapeString(item.Label)) {
				t.Errorf("server-rendered homepage is missing item %q", item.URL)
			}
		}
	}
}

func TestSSRSpecificIPLookupReturnsThatIP(t *testing.T) {
	const target = "8.8.8.8"

	status, body, _ := getBody(t, "/"+target, http.Header{"Accept": []string{"application/json"}})
	if status != http.StatusOK {
		t.Fatalf("GET /%s returned %d, want 200", target, status)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("GET /%s is not valid JSON: %v", target, err)
	}
	if payload["ip"] != target {
		t.Errorf("GET /%s reports ip=%v, want %q", target, payload["ip"], target)
	}

	status, field, _ := getBody(t, "/"+target+"/ip", http.Header{"Accept": []string{"text/plain"}})
	if status != http.StatusOK {
		t.Fatalf("GET /%s/ip returned %d, want 200", target, status)
	}
	if strings.TrimSpace(field) != target {
		t.Errorf("GET /%s/ip returned %q, want %q", target, strings.TrimSpace(field), target)
	}

	status, apiBody, _ := getBody(t, "/api/v1/ip/"+target, http.Header{"Accept": []string{"application/json"}})
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/ip/%s returned %d, want 200", target, status)
	}
	var apiPayload map[string]any
	if err := json.Unmarshal([]byte(apiBody), &apiPayload); err != nil {
		t.Fatalf("GET /api/v1/ip/%s is not valid JSON: %v", target, err)
	}
	if apiPayload["ip"] != target {
		t.Errorf("GET /api/v1/ip/%s reports ip=%v, want %q", target, apiPayload["ip"], target)
	}
}

func TestSSRContentNegotiationHonoursClient(t *testing.T) {
	_, htmlBody, htmlHeader := getBody(t, "/", nil)
	if !strings.Contains(htmlHeader.Get("Content-Type"), "text/html") {
		t.Errorf("browser request to / did not get HTML, got %q", htmlHeader.Get("Content-Type"))
	}
	if !strings.Contains(htmlBody, "<html") {
		t.Error("browser request to / returned a body without an <html> element")
	}

	_, jsonBody, jsonHeader := getBody(t, "/", http.Header{"Accept": []string{"application/json"}})
	if !strings.Contains(jsonHeader.Get("Content-Type"), "application/json") {
		t.Errorf("Accept: application/json on / returned Content-Type %q", jsonHeader.Get("Content-Type"))
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(jsonBody), &payload); err != nil {
		t.Fatalf("Accept: application/json on / is not valid JSON: %v", err)
	}
	if payload["ok"] != true {
		t.Error("Accept: application/json on / returned no success envelope")
	}
	data, ok := payload["data"].(map[string]any)
	if !ok || data["title"] == nil || data["description"] == nil || data["sections"] == nil {
		t.Errorf("Accept: application/json on / returned no canonical homepage data: %#v", payload)
	}

	_, curlBody, _ := getBody(t, "/", http.Header{"User-Agent": []string{"curl/8.5.0"}, "Accept": []string{"*/*"}})
	if strings.Contains(strings.ToLower(curlBody), "<html") {
		t.Error("curl user-agent on / returned HTML instead of plain text")
	}
	if strings.TrimSpace(curlBody) == "" {
		t.Error("curl user-agent on / returned an empty body")
	}
}

func TestSSRVersionedLookupAPIContentNegotiation(t *testing.T) {
	routes := []string{
		"/api/v1",
		"/api/v1/homepage",
		"/api/v1/json",
		"/api/v1/ip",
		"/api/v1/ip/8.8.8.8",
		"/api/v1/country",
		"/api/v1/country-iso",
		"/api/v1/city",
		"/api/v1/coordinates",
		"/api/v1/asn",
		"/api/v1/asn-org",
		"/api/v1/port/1",
		"/api/v1/version",
	}
	for _, route := range routes {
		t.Run(strings.TrimPrefix(route, "/api/v1/"), func(t *testing.T) {
			status, body, header := getBody(t, route, http.Header{"Accept": []string{"application/json"}})
			if status != http.StatusOK {
				t.Fatalf("GET %s with JSON Accept returned %d: %s", route, status, body)
			}
			if contentType := header.Get("Content-Type"); !strings.Contains(contentType, "application/json") {
				t.Fatalf("GET %s with JSON Accept returned Content-Type %q", route, contentType)
			}
			var payload any
			if err := json.Unmarshal([]byte(body), &payload); err != nil {
				t.Fatalf("GET %s with JSON Accept returned invalid JSON: %v", route, err)
			}

			status, body, header = getBody(t, route, http.Header{"Accept": []string{"text/plain"}})
			if status != http.StatusOK {
				t.Fatalf("GET %s with plain-text Accept returned %d: %s", route, status, body)
			}
			if contentType := header.Get("Content-Type"); !strings.Contains(contentType, "text/plain") {
				t.Errorf("GET %s with plain-text Accept returned Content-Type %q", route, contentType)
			}
		})
	}
}

func TestSSRAnalyticsLoadsOnlyAfterConsent(t *testing.T) {
	appURL := newAnalyticsFixtureServer(t)
	request := func(cookie string) string {
		req, err := http.NewRequest(http.MethodGet, appURL+"/", nil)
		if err != nil {
			t.Fatalf("building analytics consent request: %v", err)
		}
		req.Header.Set("User-Agent", browserUserAgent)
		if cookie != "" {
			req.Header.Set("Cookie", "cookie_consent="+cookie)
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("requesting analytics consent page: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("reading analytics consent page: %v", err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("analytics consent page returned %d", response.StatusCode)
		}
		return string(body)
	}

	withoutConsent := request("")
	if strings.Contains(withoutConsent, `src="/server/tracking.js"`) || strings.Contains(withoutConsent, "queue.simpleanalyticscdn.com/noscript.gif") {
		t.Fatal("SSR page loaded analytics before consent")
	}
	deniedConsent := url.QueryEscape(`{"essential":true,"preferences":false,"analytics":false,"timestamp":1}`)
	if denied := request(deniedConsent); strings.Contains(denied, `src="/server/tracking.js"`) || strings.Contains(denied, "queue.simpleanalyticscdn.com/noscript.gif") {
		t.Fatal("SSR page loaded analytics after analytics consent was denied")
	}
	consent := url.QueryEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":1}`)
	withConsent := request(consent)
	if !strings.Contains(withConsent, `src="/server/tracking.js"`) {
		t.Fatal("SSR page did not load configured analytics after consent")
	}
}

func TestSSRCountryPolicyBlocksFixtureCountry(t *testing.T) {
	appURL := newCountryPolicyFixtureServer(t)
	status, body := getCountryPolicyFixturePage(t, appURL)
	if status != http.StatusForbidden || !strings.Contains(body, "Access not available in your region") {
		t.Fatalf("SSR country policy response: status=%d body=%q", status, body)
	}
}

func TestSSROverlayAddressesAndRunningStatusRenderWhenEnabled(t *testing.T) {
	appURL := newOverlayFixtureServer(t)
	request := func(path string) string {
		req, err := http.NewRequest(http.MethodGet, appURL+path, nil)
		if err != nil {
			t.Fatalf("building overlay fixture request: %v", err)
		}
		req.Header.Set("User-Agent", browserUserAgent)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("requesting overlay fixture page: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("reading overlay fixture page: %v", err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("overlay fixture GET %s returned %d", path, response.StatusCode)
		}
		return string(body)
	}
	home := request("/")
	for _, address := range []string{"fixtureexample.onion", "fixtureexample.b32.i2p"} {
		if !strings.Contains(home, address) {
			t.Errorf("SSR homepage footer is missing enabled overlay address %q", address)
		}
	}
	health := request("/server/healthz")
	for _, fragment := range []string{"fixtureexample.onion", "fixtureexample.b32.i2p", "Healthy"} {
		if !strings.Contains(health, fragment) {
			t.Errorf("SSR health page is missing enabled overlay status %q", fragment)
		}
	}
}

func TestSSRStoppedOverlaysHideAddressesAndShowStoppedState(t *testing.T) {
	appURL := newStoppedOverlayFixtureServer(t)
	health := func(path string) string {
		req, err := http.NewRequest(http.MethodGet, appURL+path, nil)
		if err != nil {
			t.Fatalf("building stopped overlay request: %v", err)
		}
		req.Header.Set("User-Agent", browserUserAgent)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("requesting stopped overlay page: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("reading stopped overlay page %s: status=%d error=%v", path, response.StatusCode, err)
		}
		return string(body)
	}
	home := health("/")
	if strings.Contains(home, "fixtureexample.onion") || strings.Contains(home, "fixtureexample.b32.i2p") {
		t.Fatal("SSR homepage exposed an address for a stopped overlay")
	}
	status := health("/server/healthz")
	if !strings.Contains(status, "Unavailable") || strings.Contains(status, "fixtureexample.onion") || strings.Contains(status, "fixtureexample.b32.i2p") {
		t.Fatalf("SSR stopped overlay status/address state is incorrect: %q", status)
	}
}

func TestSSRPlainTextFieldEndpoints(t *testing.T) {
	for _, path := range []string{"/ip", "/ip.txt"} {
		status, body, header := getBody(t, path, nil)
		if status != http.StatusOK {
			t.Errorf("GET %s returned %d, want 200", path, status)
			continue
		}
		if ct := header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
			t.Errorf("GET %s Content-Type is %q, want text/plain", path, ct)
		}
		if strings.Contains(strings.ToLower(body), "<html") {
			t.Errorf("GET %s returned HTML on a plain-text endpoint", path)
		}
	}
	// The harness connects from loopback. AI.md PART 19 requires private and
	// internal addresses to bypass GeoIP lookup, so the registered field routes
	// return an empty plain-text value rather than geolocating the client.
	for _, path := range []string{"/country.txt", "/country-iso.txt", "/city.txt", "/coordinates.txt", "/asn.txt", "/asn-org.txt"} {
		status, body, _ := getBody(t, path, nil)
		if status != http.StatusOK {
			t.Errorf("GET %s returned %d for the private test client IP, want 200", path, status)
		}
		if strings.TrimSpace(body) != "" {
			t.Errorf("GET %s returned GeoIP data for the private test client IP: %q", path, body)
		}
	}
}

func TestSSRCompatibilityProfilesReturnDocumentedShapes(t *testing.T) {
	status, plain, header := getBody(t, "/compat/ifconfig.me/ip", nil)
	if status != http.StatusOK || !strings.Contains(header.Get("Content-Type"), "text/plain") || net.ParseIP(strings.TrimSpace(plain)) == nil {
		t.Fatalf("ifconfig.me compatibility response: status=%d content-type=%q body=%q", status, header.Get("Content-Type"), plain)
	}

	status, body, header := getBody(t, "/compat/ipinfo.io/8.8.8.8", nil)
	if status != http.StatusOK || !strings.Contains(header.Get("Content-Type"), "application/json") {
		t.Fatalf("ipinfo.io compatibility response: status=%d content-type=%q body=%q", status, header.Get("Content-Type"), body)
	}
	var ipinfo map[string]string
	if err := json.Unmarshal([]byte(body), &ipinfo); err != nil || ipinfo["ip"] != "8.8.8.8" {
		t.Fatalf("ipinfo.io compatibility payload = %q, decode error=%v", body, err)
	}

	status, body, header = getBody(t, "/compat/ipify?format=json", nil)
	if status != http.StatusOK || !strings.Contains(header.Get("Content-Type"), "application/json") {
		t.Fatalf("ipify compatibility response: status=%d content-type=%q body=%q", status, header.Get("Content-Type"), body)
	}
	var ipify struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(body), &ipify); err != nil || net.ParseIP(ipify.IP) == nil {
		t.Fatalf("ipify compatibility payload = %q, decode error=%v", body, err)
	}
}

func TestSSRPortCheckRendersReachabilityForItsListeningPort(t *testing.T) {
	serverURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parsing E2E server URL: %v", err)
	}
	port, err := strconv.Atoi(serverURL.Port())
	if err != nil || port < 1 || port > 65535 {
		t.Fatalf("E2E server URL has invalid port %q", serverURL.Port())
	}

	status, body, _ := getBody(t, "/port/"+strconv.Itoa(port), nil)
	if status != http.StatusOK {
		t.Fatalf("GET /port/%d returned %d, want 200: %s", port, status, body)
	}
	mustContain(t, "port-check-ssr.html", body, `id="port-result-heading"`, "SSR port-check result heading")
	mustContain(t, "port-check-ssr.html", body, "This port is reachable from the server.", "SSR port-check reachability result")
	mustContain(t, "port-check-ssr.html", body, serverURL.Hostname(), "SSR port-check address")
}

func TestSSRStandardServerPagesRender(t *testing.T) {
	cases := []struct {
		path     string
		title    string
		fragment string
	}{
		{"/server/about", "<title>About — ", "About — "},
		{"/server/help", "<title>", "<h1"},
		{"/server/privacy", "<title>", "<h1"},
		{"/server/terms", "<title>", "<h1"},
		{"/server/contact", "<title>", "<form"},
		{"/server/preferences", "<title>Preferences — ", "more-preferences"},
		{"/server/preferences/sync", "<title>Preference sync — ", "preferences-export-code"},
		{"/server/healthz", "<title>", "status-banner"},
	}
	for _, tc := range cases {
		status, body, header := getBody(t, tc.path, nil)
		if status != http.StatusOK {
			t.Errorf("GET %s returned %d, want 200", tc.path, status)
			continue
		}
		if ct := header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("GET %s Content-Type is %q, want text/html", tc.path, ct)
		}
		artifact := strings.ReplaceAll(strings.TrimPrefix(tc.path, "/"), "/", "-") + ".html"
		mustContain(t, artifact, body, tc.title, "title of "+tc.path)
		mustContain(t, artifact, body, tc.fragment, "content of "+tc.path)
		mustContain(t, artifact, body, `<html lang="en"`, "lang attribute of "+tc.path)
		mustContain(t, artifact, body, `name="viewport"`, "viewport meta of "+tc.path)
	}
}

func TestSSRServerIndexRedirectsToAbout(t *testing.T) {
	res := browserRequest(t, http.MethodGet, "/server", nil)
	defer res.Body.Close()
	if res.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("GET /server returned %d, want 301", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/server/about" {
		t.Errorf("GET /server redirected to %q, want /server/about", loc)
	}
}

func TestSSRInvalidSecurityReportRendersNotFoundPage(t *testing.T) {
	status, body, header := getBody(t, "/server/security/report/invalid-tracking-id", nil)
	if status != http.StatusNotFound {
		t.Fatalf("invalid security report returned %d, want 404", status)
	}
	if !strings.Contains(header.Get("Content-Type"), "text/html") {
		t.Errorf("invalid security report Content-Type is %q, want text/html", header.Get("Content-Type"))
	}
	mustContain(t, "security-report-not-found.html", body, `<main id="main-content"`, "themed not-found main landmark")
}

func TestSSRValidSecurityReportStatusPageRenders(t *testing.T) {
	path, err := seedSecurityReportStatusRoute()
	if err != nil {
		t.Fatalf("seeding valid report status page: %v", err)
	}
	status, body, header := getBody(t, path, nil)
	if status != http.StatusOK {
		t.Fatalf("GET valid security report status page returned %d, want 200", status)
	}
	if !strings.Contains(header.Get("Content-Type"), "text/html") {
		t.Errorf("valid security report status Content-Type is %q, want text/html", header.Get("Content-Type"))
	}
	if header.Get("Cache-Control") != "no-store" || header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("valid security report status headers are Cache-Control=%q Referrer-Policy=%q", header.Get("Cache-Control"), header.Get("Referrer-Policy"))
	}
	mustContain(t, "security-report-status.html", body, `class="page-title"`, "status page title")
	mustContain(t, "security-report-status.html", body, `class="section-card"`, "status page content card")
	mustContain(t, "security-report-status.html", body, "Received", "initial report status")
}

func TestSSRGeoIPMapPreviewRendersFixtureCoordinates(t *testing.T) {
	appURL := newMapFixtureServer(t)
	status, body := getMapFixturePage(t, appURL)
	if status != http.StatusOK {
		t.Fatalf("GET deterministic map page returned %d, want 200", status)
	}
	mustContain(t, "map-preview.html", body, `class="map-preview" data-map-status="loading"`, "server-rendered map preview")
	mustContain(t, "map-preview.html", body, `data-js-map-tile`, "lazy map tile")
	mustContain(t, "map-preview.html", body, "37.7749", "fixture latitude")
	mustContain(t, "map-preview.html", body, "-122.4194", "fixture longitude")
	mustContain(t, "map-preview.html", body, "Fixture City", "fixture city")
	mustContain(t, "map-preview.html", body, "Example", "fixture country")
	mustContain(t, "map-preview.html", body, "fixture.ptr.example.test", "fixture reverse-DNS hostname")
	mustContain(t, "map-preview.html", body, "Deterministic E2E tile fixture", "map attribution")
}

func TestSSRThreatFixtureRendersVPNProxyAndTorExitResults(t *testing.T) {
	appURL := newThreatFixtureServer(t)
	request := func(path string) (int, string) {
		req, err := http.NewRequest(http.MethodGet, appURL+path, nil)
		if err != nil {
			t.Fatalf("building threat fixture request: %v", err)
		}
		req.Header.Set("User-Agent", browserUserAgent)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("requesting threat fixture: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("reading threat fixture: %v", err)
		}
		return response.StatusCode, string(body)
	}
	for _, tc := range []struct {
		ip    string
		label string
	}{
		{ip: "8.8.8.8", label: "VPN / Proxy"},
		{ip: "8.8.4.4", label: "Tor Exit Node"},
	} {
		status, body := request("/?ip=" + tc.ip)
		if status != http.StatusOK || !strings.Contains(body, tc.label) || !strings.Contains(body, "true") {
			t.Errorf("SSR %s threat result: status=%d body contains label=%t true=%t", tc.ip, status, strings.Contains(body, tc.label), strings.Contains(body, "true"))
		}
	}
	status, body := request("/api/v1/ip/1.1.1.1")
	if status != http.StatusOK || !strings.Contains(body, `"is_proxy": true`) {
		t.Fatalf("SSR proxy API result: status=%d body=%q", status, body)
	}
}

func TestSSRSecurityReportSubmissionReviewAndConfirm(t *testing.T) {
	path := securityReportFormPath(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.3")}}
	client := &http.Client{
		Jar:       jar,
		Timeout:   30 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	getRequest, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	getRequest.Header.Set("User-Agent", browserUserAgent)
	getResponse, err := client.Do(getRequest)
	if err != nil {
		t.Fatalf("GET security report form: %v", err)
	}
	formBody, err := io.ReadAll(getResponse.Body)
	getResponse.Body.Close()
	if err != nil {
		t.Fatalf("reading security report form: %v", err)
	}
	if getResponse.StatusCode != http.StatusOK {
		t.Fatalf("GET security report form returned %d, want 200", getResponse.StatusCode)
	}
	for _, field := range []string{"security_id", "affected_component", "steps_to_reproduce", "coordinated_disclosure_agreement", "captcha_answer"} {
		if !strings.Contains(string(formBody), `name="`+field+`"`) {
			t.Errorf("SSR security report form is missing %q", field)
		}
	}
	if !hasRequiredInput(formBody, "captcha_answer") {
		t.Error("SSR security report CAPTCHA does not expose required-field validation")
	}
	if strings.Contains(string(formBody), `name="type"`) {
		t.Fatal("SSR security report form includes a type field that the security contract forbids")
	}
	csrf := formFieldValue(t, formBody, "csrf_token")
	formToken := formFieldValue(t, formBody, "form_token")
	captchaID := formFieldValue(t, formBody, "captcha_id")
	questionMatch := simpleCaptchaQuestionPattern.FindSubmatch(formBody)
	if len(questionMatch) != 2 {
		t.Fatal("SSR security report form has no simple CAPTCHA question")
	}
	answer, err := solveSimpleCaptcha(html.UnescapeString(string(questionMatch[1])))
	if err != nil {
		t.Fatalf("solving SSR security report CAPTCHA: %v", err)
	}
	reportURL := baseURL + "/server/contact"
	formURL, err := url.Parse(path)
	if err != nil {
		t.Fatalf("parsing security report form URL: %v", err)
	}
	securityID := formURL.Query().Get("security_id")
	values := url.Values{
		"csrf_token": {csrf}, "form_token": {formToken}, "step": {"submit"}, "website": {""},
		"security_id": {securityID}, "name": {"E2E Researcher"}, "email": {"researcher@example.test"},
		"affected_component": {"frontend"}, "severity": {"high"}, "summary": {"Deterministic E2E security report"},
		"steps_to_reproduce": {"Open the report page and submit this fixture."}, "impact": {"The report follows the review and confirmation flow."},
		"credit_preference": {"anonymous"}, "coordinated_disclosure_agreement": {"true"}, "captcha_id": {captchaID}, "captcha_answer": {answer},
	}
	time.Sleep(5 * time.Second)
	reviewBody := postContactForm(t, client, reportURL, values)
	if !bytes.Contains(reviewBody, []byte(`id="contact-review-heading"`)) {
		t.Fatalf("security report submit did not render the review step")
	}
	confirmValues := url.Values{
		"csrf_token": {formFieldValue(t, reviewBody, "csrf_token")}, "form_token": {formFieldValue(t, reviewBody, "form_token")},
		"step": {"confirm"}, "website": {""}, "review_token": {formFieldValue(t, reviewBody, "review_token")},
		"security_id": {securityID}, "name": {"E2E Researcher"}, "email": {"researcher@example.test"},
		"affected_component": {"frontend"}, "severity": {"high"}, "summary": {"Deterministic E2E security report"},
		"steps_to_reproduce": {"Open the report page and submit this fixture."}, "impact": {"The report follows the review and confirmation flow."},
		"credit_preference": {"anonymous"}, "coordinated_disclosure_agreement": {"true"}, "confirmed": {"true"},
	}
	time.Sleep(5 * time.Second)
	receipt := postContactForm(t, client, reportURL, confirmValues)
	if !bytes.Contains(receipt, []byte(`id="contact-section-2"`)) || !bytes.Contains(receipt, []byte("sec_")) {
		text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(receipt), " ")
		text = strings.Join(strings.Fields(html.UnescapeString(text)), " ")
		t.Fatalf("confirmed security report response has no tracking receipt: %s", text)
	}
}

func TestSSRPublicAbuseDMCAAndPrivacyFormsRenderRequiredFields(t *testing.T) {
	cases := []struct {
		typeName string
		fields   []string
	}{
		{typeName: "abuse", fields: []string{"reported_url", "reason", "subject", "message"}},
		{typeName: "dmca", fields: []string{"reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message"}},
		{typeName: "privacy", fields: []string{"request_kind", "subject", "message"}},
	}
	for _, tc := range cases {
		status, body, _ := getBody(t, "/server/contact?type="+tc.typeName, nil)
		if status != http.StatusOK {
			t.Errorf("SSR %s form returned %d", tc.typeName, status)
			continue
		}
		for _, field := range tc.fields {
			if !strings.Contains(body, `name="`+field+`"`) {
				t.Errorf("SSR %s form is missing field %q", tc.typeName, field)
			}
		}
		if !hasRequiredInput([]byte(body), "captcha_answer") {
			t.Errorf("SSR %s form has no required CAPTCHA validation", tc.typeName)
		}
	}
}

func hasRequiredInput(body []byte, name string) bool {
	for _, input := range regexp.MustCompile(`<input\b[^>]*>`).FindAll(body, -1) {
		if strings.Contains(string(input), `name="`+name+`"`) && regexp.MustCompile(`\srequired(\s|=|>)`).Match(input) {
			return true
		}
	}
	return false
}

func formFieldValue(t *testing.T, body []byte, name string) string {
	t.Helper()
	pattern := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `"\s+value="([^"]*)"`)
	match := pattern.FindSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("form response has no %q value", name)
	}
	return html.UnescapeString(string(match[1]))
}

func postContactForm(t *testing.T, client *http.Client, target string, values url.Values) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("building contact form request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Origin", canonicalE2EOrigin())
	req.Header.Set("Referer", canonicalE2EOrigin()+"/server/contact")
	response, err := client.Do(req)
	if err != nil {
		t.Fatalf("posting contact form: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("reading contact form response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(body), " ")
		text = strings.Join(strings.Fields(html.UnescapeString(text)), " ")
		t.Fatalf("contact form POST returned %d, want 200: %s", response.StatusCode, text)
	}
	return body
}

func TestSSRUnknownPathRendersThemedErrorPage(t *testing.T) {
	status, body, header := getBody(t, "/this-page-does-not-exist", nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET /this-page-does-not-exist returned %d, want 404", status)
	}
	if ct := header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("404 Content-Type is %q, want text/html", ct)
	}
	mustContain(t, "404.html", body, `class="page-title">404 Not Found`, "404 page title element")
	mustContain(t, "404.html", body, `class="section-card"`, "404 page error container")
	mustContain(t, "404.html", body, `href="/"`, "404 page return-home link")
	for _, leak := range []string{"goroutine ", "/root/", "panic:"} {
		if strings.Contains(body, leak) {
			saveArtifact(t, "404.html", []byte(body))
			t.Errorf("404 page leaks internals: found %q", leak)
		}
	}
}

func TestSSRDebugError500RendersThemedPage(t *testing.T) {
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+e2eOperatorToken)
	status, body, responseHeader := getBody(t, "/debug/error500", header)
	if status != http.StatusInternalServerError {
		t.Fatalf("GET /debug/error500 returned %d, want 500; body=%s", status, body)
	}
	if ct := responseHeader.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("debug 500 Content-Type is %q, want text/html", ct)
	}
	mustContain(t, "debug-error500.html", body, `class="page-title">500 Internal Server Error`, "themed 500 page title")
	mustContain(t, "debug-error500.html", body, `class="section-card"`, "themed 500 page container")
}

func TestSSRWellKnownAndMetadataEndpoints(t *testing.T) {
	cases := []struct {
		path     string
		fragment string
	}{
		{"/robots.txt", "User-agent"},
		{"/.well-known/security.txt", "Contact"},
		{"/llms.txt", "ipgaze"},
	}
	for _, tc := range cases {
		status, body, _ := getBody(t, tc.path, nil)
		if status != http.StatusOK {
			t.Errorf("GET %s returned %d, want 200", tc.path, status)
			continue
		}
		if !strings.Contains(body, tc.fragment) {
			t.Errorf("GET %s does not contain %q", tc.path, tc.fragment)
		}
	}

	status, body, _ := getBody(t, "/manifest.json", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /manifest.json returned %d, want 200", status)
	}
	var manifest map[string]any
	if err := json.Unmarshal([]byte(body), &manifest); err != nil {
		t.Fatalf("GET /manifest.json is not valid JSON: %v", err)
	}
	if manifest["name"] == nil || manifest["start_url"] == nil {
		t.Errorf("manifest.json is missing name or start_url: %v", manifest)
	}
}

func TestSSRAPIDocsPagesRender(t *testing.T) {
	status, swagger, _ := getBody(t, "/server/docs/swagger", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /server/docs/swagger returned %d, want 200", status)
	}
	mustContain(t, "swagger.html", swagger, `id="swagger-ui"`, "swagger UI mount point")
	mustContain(t, "swagger.html", swagger, "/static/vendor/swagger-ui/swagger-ui.css", "vendored swagger stylesheet")

	status, graphiql, _ := getBody(t, "/server/docs/graphql", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /server/docs/graphql returned %d, want 200", status)
	}
	mustContain(t, "graphiql.html", graphiql, "GraphQL", "GraphiQL explorer page")

	status, spec, _ := getBody(t, "/api/swagger", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/swagger returned %d, want 200", status)
	}
	var doc struct {
		OpenAPI    string                     `json:"openapi"`
		Paths      map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		t.Fatalf("GET /api/swagger is not valid JSON: %v", err)
	}
	paths := make(map[string]map[string]any, len(doc.Paths))
	for path, raw := range doc.Paths {
		var operations map[string]any
		if err := json.Unmarshal(raw, &operations); err != nil || operations == nil {
			t.Errorf("GET /api/swagger path %q is not an object: %s", path, raw)
			continue
		}
		paths[path] = operations
	}
	if doc.OpenAPI == "" {
		t.Error("OpenAPI spec has no openapi version field")
	}

	// Every documented path must be a route the server actually serves —
	// a spec that advertises endpoints the router does not have is a lie
	// to every API consumer.
	documented := make([]string, 0, len(doc.Paths))
	for path := range doc.Paths {
		documented = append(documented, path)
	}
	sort.Strings(documented)
	if len(documented) == 0 {
		t.Fatal("OpenAPI spec documents no paths at all")
	}
	optionalWhenUnconfigured := map[string]bool{
		"/.well-known/pgp-key.asc": true,
		"/server/tracking.js":      true,
	}
	pathValues := map[string]string{
		"field": "ip", "filename": "ipgaze-cli-linux-amd64", "id": "00000000-0000-7000-8000-000000000000",
		"ip": "8.8.8.8", "name": "default", "n": "1", "path": "missing-asset",
		"port": "443", "tracking_id": "invalid-tracking-id", "x": "0", "y": "0", "z": "1",
	}
	pathParameter := regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)
	skipReasons := map[string]string{
		"apiMcp":                "Bearer route is covered by the MCP authentication lifecycle test",
		"mcpRootAlias":          "Bearer route is covered by the MCP authentication lifecycle test",
		"v1Mcp":                 "Bearer route is covered by the MCP authentication lifecycle test",
		"v1AuthCheck":           "Bearer route is covered by the owner-token authentication lifecycle test",
		"v1TokensList":          "requires an owner bearer token; covered by owner-token lifecycle tests",
		"v1TokensLinkedCreate":  "requires an owner bearer token; covered by owner-token lifecycle tests",
		"v1TokensPrimaryRevoke": "requires seeded owner-token state; covered by owner-token lifecycle tests",
		"v1TokensPrimaryReveal": "requires seeded owner-token state; covered by owner-token lifecycle tests",
		"v1TokensPrimaryRotate": "requires seeded owner-token state; covered by owner-token lifecycle tests",
		"v1TokensLinkedRevoke":  "requires a seeded linked-token ID; covered by owner-token lifecycle tests",
		"v1TokensLinkedUpdate":  "requires a seeded linked-token ID; covered by owner-token lifecycle tests",
		"v1TokensLinkedReveal":  "requires a seeded linked-token ID; covered by owner-token lifecycle tests",
		"v1TokensLinkedRotate":  "requires a seeded linked-token ID; covered by owner-token lifecycle tests",
		"v1TokensIssue":         "creates durable primary-token state; covered by owner-token lifecycle tests",
	}
	for _, documentedPath := range documented {
		path := pathParameter.ReplaceAllStringFunc(documentedPath, func(parameter string) string {
			name := strings.TrimSuffix(strings.TrimPrefix(parameter, "{"), "}")
			if value, ok := pathValues[name]; ok {
				return value
			}
			return parameter
		})
		if strings.Contains(path, "{") {
			t.Errorf("OpenAPI path %q has an E2E parameter without a sample value", documentedPath)
			continue
		}
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			operationValue, ok := paths[documentedPath][strings.ToLower(method)]
			if !ok {
				continue
			}
			operation, ok := operationValue.(map[string]any)
			if !ok {
				t.Errorf("OpenAPI %s %s operation has unexpected shape %T", method, documentedPath, operationValue)
				continue
			}
			operationID, _ := operation["operationId"].(string)
			if reason := skipReasons[operationID]; reason != "" {
				t.Logf("SKIP OpenAPI %s %s: %s", method, documentedPath, reason)
				continue
			}
			if optionalWhenUnconfigured[path] {
				t.Logf("SKIP OpenAPI %s %s: optional data/provider is not configured in the E2E instance", method, documentedPath)
				continue
			}
			responses, ok := operation["responses"].(map[string]any)
			if !ok || len(responses) == 0 {
				t.Errorf("OpenAPI %s %s operation has no documented responses", method, documentedPath)
				continue
			}
			query := url.Values{}
			invalidRequiredParameter := false
			if params, ok := operation["parameters"].([]any); ok {
				for _, rawParameter := range params {
					parameter, ok := rawParameter.(map[string]any)
					if !ok || parameter["in"] != "query" {
						continue
					}
					name, _ := parameter["name"].(string)
					if name == "" {
						continue
					}
					sample := openAPIParameterSample(name, parameter["schema"], doc.Components.Schemas)
					if parameter["required"] == true && sample == "" {
						t.Errorf("OpenAPI %s %s has no fixture mapping for required query parameter %q", method, documentedPath, name)
						invalidRequiredParameter = true
						continue
					}
					if sample != "" {
						query.Set(name, sample)
					}
				}
			}
			if invalidRequiredParameter {
				continue
			}
			requestBody, hasBody := operation["requestBody"].(map[string]any)
			var body []byte
			contentType := ""
			if hasBody {
				content, ok := requestBody["content"].(map[string]any)
				if !ok || len(content) == 0 {
					t.Errorf("OpenAPI %s %s request body has no media type", method, documentedPath)
					continue
				}
				for _, media := range openAPIMediaTypes(content) {
					rawMedia := content[media]
					contentType = media
					mediaObject, _ := rawMedia.(map[string]any)
					sample, sampleOK := openAPIBodySample(operationID, mediaObject["schema"], doc.Components.Schemas)
					if !sampleOK {
						t.Errorf("OpenAPI %s %s has no usable request fixture", method, documentedPath)
						continue
					}
					encoded, encodeErr := encodeOpenAPIBody(media, sample)
					if encodeErr != nil {
						t.Errorf("OpenAPI %s %s fixture encoding failed: %v", method, documentedPath, encodeErr)
						continue
					}
					body = encoded
					break
				}
			}
			if operationID == "reportBrowser" {
				contentType = "application/reports+json"
				body = []byte(`[{"type":"test","body":{}}]`)
			}
			requestPath := path
			if encoded := query.Encode(); encoded != "" {
				requestPath += "?" + encoded
			}
			var res *http.Response
			if operationID == "v1Contact" {
				res = submitContactAPIRequest(t, "application/json")
			} else {
				res = openAPIRouteRequest(t, method, requestPath, contentType, body)
			}
			responseBody, readErr := io.ReadAll(res.Body)
			res.Body.Close()
			if readErr != nil {
				t.Errorf("OpenAPI %s %s response body read failed: %v", method, path, readErr)
				continue
			}
			statusKey := strconv.Itoa(res.StatusCode)
			if _, explicitlyDocumented := responses[statusKey]; !explicitlyDocumented {
				t.Errorf("OpenAPI %s %s returned undocumented status %d (responses: %v)", method, path, res.StatusCode, responseStatusKeys(responses))
				continue
			}
			successDocumented := false
			for code := range responses {
				status, parseErr := strconv.Atoi(code)
				if parseErr == nil && status >= 200 && status < 300 {
					successDocumented = true
					if status == res.StatusCode {
						break
					}
				}
			}
			if !successDocumented || res.StatusCode < 200 || res.StatusCode >= 300 {
				var apiError struct {
					Error   string `json:"error"`
					Message string `json:"message"`
				}
				_ = json.Unmarshal(responseBody, &apiError)
				t.Errorf("OpenAPI %s %s returned %d for a valid fixture; documented success statuses: %v; error=%s message=%q", method, path, res.StatusCode, documentedSuccessStatusKeys(responses), apiError.Error, apiError.Message)
			}
			if bodyErr := openAPIResponseBodyError(responses[statusKey], res.Header.Get("Content-Type"), responseBody); bodyErr != nil {
				t.Errorf("OpenAPI %s %s response body violates its documented content: %v", method, path, bodyErr)
			}
			if strings.HasPrefix(path, "/api/") && !openAPITextNegotiationExempt(operationID, responses) && openAPIHasSuccessMediaType(responses, "application/json") {
				var textResponse *http.Response
				if operationID == "v1Contact" {
					textResponse = submitContactAPIRequest(t, "text/plain")
				} else {
					textResponse = openAPIRouteRequestWithAccept(t, method, requestPath, contentType, body, "text/plain")
				}
				textBody, textReadErr := io.ReadAll(textResponse.Body)
				textResponse.Body.Close()
				if textReadErr != nil {
					t.Errorf("OpenAPI %s %s text response read failed: %v", method, path, textReadErr)
				} else if textResponse.StatusCode < http.StatusOK || textResponse.StatusCode >= http.StatusMultipleChoices {
					t.Errorf("OpenAPI %s %s with Accept: text/plain returned %d: %s", method, path, textResponse.StatusCode, textBody)
				} else if !strings.HasPrefix(strings.ToLower(textResponse.Header.Get("Content-Type")), "text/plain") {
					t.Errorf("OpenAPI %s %s with Accept: text/plain returned Content-Type %q", method, path, textResponse.Header.Get("Content-Type"))
				}
			}
			if method == http.MethodGet && !strings.HasPrefix(path, "/api/") && openAPIHasSuccessMediaType(responses, "text/html") {
				textResponse := openAPIRouteRequestWithAccept(t, method, requestPath, contentType, body, "text/plain")
				textBody, textReadErr := io.ReadAll(textResponse.Body)
				textResponse.Body.Close()
				if textReadErr != nil {
					t.Errorf("OpenAPI page %s text response read failed: %v", path, textReadErr)
				} else if textResponse.StatusCode < http.StatusOK || textResponse.StatusCode >= http.StatusMultipleChoices {
					t.Errorf("OpenAPI page %s with Accept: text/plain returned %d: %s", path, textResponse.StatusCode, textBody)
				} else if !strings.HasPrefix(strings.ToLower(textResponse.Header.Get("Content-Type")), "text/plain") {
					t.Errorf("OpenAPI page %s with Accept: text/plain returned Content-Type %q", path, textResponse.Header.Get("Content-Type"))
				} else if regexp.MustCompile(`(?i)<(?:!doctype|/?(?:html|body|head)(?:[[:space:]>]))`).MatchString(string(textBody)) {
					t.Errorf("OpenAPI page %s with Accept: text/plain returned HTML markup", path)
				}
			}
			if method == http.MethodGet && strings.HasSuffix(strings.ToLower(path), ".txt") {
				txtResponse := openAPIRouteRequestWithAccept(t, method, requestPath, contentType, body, "*/*")
				txtBody, txtReadErr := io.ReadAll(txtResponse.Body)
				txtResponse.Body.Close()
				if txtReadErr != nil {
					t.Errorf("OpenAPI .txt route %s response read failed: %v", path, txtReadErr)
				} else if txtResponse.StatusCode != http.StatusOK {
					t.Errorf("OpenAPI .txt route %s returned %d: %s", path, txtResponse.StatusCode, txtBody)
				} else if !strings.HasPrefix(strings.ToLower(txtResponse.Header.Get("Content-Type")), "text/plain") {
					t.Errorf("OpenAPI .txt route %s returned Content-Type %q", path, txtResponse.Header.Get("Content-Type"))
				} else if strings.TrimSpace(string(txtBody)) == "" {
					t.Errorf("OpenAPI .txt route %s returned an empty body", path)
				}
			}
		}
	}
	status, _, _ = getBody(t, "/security.txt", nil)
	if status != http.StatusNotFound {
		t.Errorf("GET /security.txt returned %d, want 404", status)
	}
}

func responseStatusKeys(responses map[string]any) []string {
	keys := make([]string, 0, len(responses))
	for key := range responses {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func documentedSuccessStatusKeys(responses map[string]any) []string {
	var keys []string
	for key := range responses {
		status, err := strconv.Atoi(key)
		if err == nil && status >= 200 && status < 300 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func openAPIHasSuccessMediaType(responses map[string]any, expected string) bool {
	for status, rawResponse := range responses {
		code, err := strconv.Atoi(status)
		if err != nil || code < http.StatusOK || code >= http.StatusMultipleChoices {
			continue
		}
		response, ok := rawResponse.(map[string]any)
		if !ok {
			continue
		}
		content, ok := response["content"].(map[string]any)
		if !ok {
			continue
		}
		for mediaType := range content {
			if strings.EqualFold(mediaType, expected) {
				return true
			}
		}
	}
	return false
}

func openAPIResponseBodyError(responseSpec any, contentType string, body []byte) error {
	response, ok := responseSpec.(map[string]any)
	if !ok {
		return nil
	}
	content, ok := response["content"].(map[string]any)
	if !ok || len(content) == 0 {
		return nil
	}
	actualMediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	documented := false
	for mediaType := range content {
		mediaType = strings.ToLower(mediaType)
		if mediaType == actualMediaType || strings.HasSuffix(mediaType, "/*") && strings.HasPrefix(actualMediaType, strings.TrimSuffix(mediaType, "*")) {
			documented = true
			break
		}
	}
	if !documented {
		return fmt.Errorf("Content-Type %q is not among documented types %v", actualMediaType, responseContentTypes(content))
	}
	switch {
	case actualMediaType == "application/json" || strings.HasSuffix(actualMediaType, "+json"):
		if !json.Valid(body) {
			return fmt.Errorf("Content-Type %q body is not valid JSON", actualMediaType)
		}
	case actualMediaType == "text/html":
		if !regexp.MustCompile(`(?i)<(?:!doctype|/?html(?:[[:space:]>]))`).Match(body) {
			return fmt.Errorf("Content-Type text/html body has no HTML document marker")
		}
	case actualMediaType == "text/plain":
		if regexp.MustCompile(`(?i)<(?:!doctype|/?(?:html|body|head)(?:[[:space:]>]))`).Match(body) {
			return fmt.Errorf("Content-Type text/plain body contains HTML document markup")
		}
	}
	return nil
}

func responseContentTypes(content map[string]any) []string {
	types := make([]string, 0, len(content))
	for mediaType := range content {
		types = append(types, mediaType)
	}
	sort.Strings(types)
	return types
}

func openAPIRouteRequest(t *testing.T, method, path, contentType string, body []byte) *http.Response {
	return openAPIRouteRequestWithAccept(t, method, path, contentType, body, "application/json")
}

func openAPIRouteRequestWithAccept(t *testing.T, method, path, contentType string, body []byte, accept string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, baseURL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("building OpenAPI fixture request for %s %s: %v", method, path, err)
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("User-Agent", browserUserAgent)
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
		if !strings.Contains(request.URL.Path, "/api/") {
			csrfToken := openAPICSRFToken(t)
			request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
			request.Header.Set("X-CSRF-Token", csrfToken)
		}
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := openAPIRouteClient().Do(request)
	if err != nil {
		t.Fatalf("requesting OpenAPI fixture %s %s: %v", method, path, err)
	}
	return response
}

func openAPITextNegotiationExempt(operationID string, responses map[string]any) bool {
	operationID = strings.ToLower(strings.ReplaceAll(operationID, "_", ""))
	if operationID == "apigraphqlget" || operationID == "v1graphqlget" {
		return true
	}
	for status, rawResponse := range responses {
		code, err := strconv.Atoi(status)
		if err != nil || code < http.StatusOK || code >= http.StatusMultipleChoices {
			continue
		}
		response, ok := rawResponse.(map[string]any)
		if !ok {
			continue
		}
		content, ok := response["content"].(map[string]any)
		if !ok {
			continue
		}
		for mediaType := range content {
			if strings.EqualFold(mediaType, "application/octet-stream") {
				return true
			}
		}
	}
	return false
}

func TestOpenAPITextNegotiationExemptions(t *testing.T) {
	for _, test := range []struct {
		name      string
		operation string
		responses map[string]any
		want      bool
	}{
		{name: "GraphQL protocol response", operation: "v1GraphqlGet", want: true},
		{name: "binary download", operation: "cliBinaryV1", responses: map[string]any{
			"200": map[string]any{"content": map[string]any{"application/octet-stream": map[string]any{}}},
		}, want: true},
		{name: "ordinary JSON API", operation: "v1Homepage", responses: map[string]any{
			"200": map[string]any{"content": map[string]any{"application/json": map[string]any{}}},
		}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := openAPITextNegotiationExempt(test.operation, test.responses); got != test.want {
				t.Fatalf("openAPITextNegotiationExempt(%q) = %t, want %t", test.operation, got, test.want)
			}
		})
	}
}

func openAPIRouteClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func openAPICSRFToken(t *testing.T) string {
	t.Helper()
	serverURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parsing E2E server URL for CSRF fixture: %v", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("creating E2E CSRF cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/", nil)
	if err != nil {
		t.Fatalf("building E2E CSRF bootstrap request: %v", err)
	}
	request.Header.Set("User-Agent", browserUserAgent)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("requesting E2E CSRF bootstrap page: %v", err)
	}
	response.Body.Close()
	for _, cookie := range jar.Cookies(serverURL) {
		if cookie.Name == "csrf_token" && cookie.Value != "" {
			return cookie.Value
		}
	}
	t.Fatal("E2E bootstrap page did not set a CSRF cookie")
	return ""
}

func submitContactAPIRequest(t *testing.T, accept string) *http.Response {
	t.Helper()
	definition := openAPIRouteRequest(t, http.MethodGet, "/api/v1/server/contact", "", nil)
	var response struct {
		Data struct {
			FormToken string `json:"form_token"`
			Captcha   struct {
				Provider  string `json:"provider"`
				CaptchaID string `json:"captcha_id"`
				Question  string `json:"question"`
			} `json:"captcha"`
		} `json:"data"`
	}
	if err := json.NewDecoder(definition.Body).Decode(&response); err != nil {
		definition.Body.Close()
		t.Fatalf("decoding contact API form definition: %v", err)
	}
	definition.Body.Close()
	if response.Data.FormToken == "" || response.Data.Captcha.Provider != "simple" || response.Data.Captcha.CaptchaID == "" || response.Data.Captcha.Question == "" {
		t.Fatalf("contact API form definition lacks its simple CAPTCHA fixture: %#v", response.Data)
	}
	answer, err := solveSimpleCaptcha(response.Data.Captcha.Question)
	if err != nil {
		t.Fatalf("solving contact API CAPTCHA: %v", err)
	}
	time.Sleep(5 * time.Second)
	payload, err := json.Marshal(map[string]any{
		"form_token":     response.Data.FormToken,
		"step":           "submit",
		"name":           "E2E Contact",
		"email":          "contact@example.test",
		"subject":        "API route contract",
		"message":        "Valid deterministic contact fixture.",
		"type":           "abuse",
		"reported_url":   canonicalE2EOrigin() + "/server/security",
		"reason":         "terms_violation",
		"captcha_id":     response.Data.Captcha.CaptchaID,
		"captcha_answer": answer,
	})
	if err != nil {
		t.Fatalf("encoding contact API fixture: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/server/contact", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("building contact API fixture request: %v", err)
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", browserUserAgent)
	request.Header.Set("Origin", canonicalE2EOrigin())
	request.Header.Set("Referer", canonicalE2EOrigin()+"/server/contact")
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	client := &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext},
		Timeout:   30 * time.Second,
	}
	result, err := client.Do(request)
	if err != nil {
		t.Fatalf("submitting contact API fixture: %v", err)
	}
	return result
}

func openAPIBodySample(operationID string, schema any, components map[string]any) (any, bool) {
	if operationID == "reportBrowser" {
		return []any{map[string]any{"type": "test", "body": map[string]any{}}}, true
	}
	return openAPISchemaSample(schema, "", components)
}

func openAPIMediaTypes(content map[string]any) []string {
	mediaTypes := make([]string, 0, len(content))
	for mediaType := range content {
		mediaTypes = append(mediaTypes, mediaType)
	}
	sort.Strings(mediaTypes)
	for i, mediaType := range mediaTypes {
		if mediaType == "application/json" {
			copy(mediaTypes[1:i+1], mediaTypes[:i])
			mediaTypes[0] = mediaType
			break
		}
	}
	return mediaTypes
}

func encodeOpenAPIBody(mediaType string, sample any) ([]byte, error) {
	if strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
		fields, ok := sample.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("form fixture has type %T, want object", sample)
		}
		values := url.Values{}
		for key, value := range fields {
			values.Set(key, fmt.Sprint(value))
		}
		return []byte(values.Encode()), nil
	}
	if strings.Contains(strings.ToLower(mediaType), "json") {
		return json.Marshal(sample)
	}
	return nil, fmt.Errorf("unsupported request fixture media type %q", mediaType)
}

func openAPIParameterSample(name string, schema any, components map[string]any) string {
	if name == "query" {
		return "query test { v1Ip { ip } }"
	}
	if name == "variables" {
		return "{}"
	}
	sample, ok := openAPISchemaSample(schema, name, components)
	if !ok {
		return ""
	}
	if value, ok := sample.(string); ok {
		return value
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func openAPISchemaSample(raw any, property string, components map[string]any) (any, bool) {
	schema, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	if ref, ok := schema["$ref"].(string); ok {
		const prefix = "#/components/schemas/"
		if !strings.HasPrefix(ref, prefix) {
			return nil, false
		}
		resolved, ok := components[strings.TrimPrefix(ref, prefix)]
		if !ok {
			return nil, false
		}
		return openAPISchemaSample(resolved, property, components)
	}
	if example, ok := schema["example"]; ok {
		return example, true
	}
	switch schema["type"] {
	case "string":
		if values, ok := schema["enum"].([]any); ok && len(values) > 0 {
			return values[0], true
		}
		switch property {
		case "email":
			return "ada@example.test", true
		case "name":
			return "Ada Lovelace", true
		case "subject":
			return "E2E route contract", true
		case "message":
			return "Valid route fixture.", true
		case "ip":
			return "8.8.8.8", true
		case "query":
			return "query test { v1Ip { ip } }", true
		case "theme":
			return "dark", true
		case "lang":
			return "en", true
		case "type":
			return "feedback", true
		default:
			return "test", true
		}
	case "boolean":
		return false, true
	case "integer", "number":
		return 1, true
	case "array":
		items, ok := schema["items"]
		if !ok {
			return []any{}, true
		}
		item, ok := openAPISchemaSample(items, property, components)
		if !ok {
			return nil, false
		}
		return []any{item}, true
	case "object":
		properties, ok := schema["properties"].(map[string]any)
		if !ok {
			return map[string]any{}, true
		}
		object := make(map[string]any, len(properties))
		for name, child := range properties {
			value, ok := openAPISchemaSample(child, name, components)
			if !ok {
				return nil, false
			}
			object[name] = value
		}
		return object, true
	default:
		return nil, false
	}
}

func TestOpenAPIBodyFixtureFailsWithoutSchemaMapping(t *testing.T) {
	if _, ok := openAPIBodySample("unmappedOperation", nil, nil); ok {
		t.Fatal("OpenAPI body fixture accepted an operation without a schema mapping")
	}
	if sample := openAPIParameterSample("unknown", map[string]any{"type": "custom"}, nil); sample != "" {
		t.Fatalf("unknown required query parameter fixture = %q, want no mapping", sample)
	}
}

func TestOpenAPIBodyFixtureUsesDocumentedMediaType(t *testing.T) {
	content := map[string]any{
		"application/x-www-form-urlencoded": map[string]any{},
		"application/json":                  map[string]any{},
	}
	if got := openAPIMediaTypes(content); len(got) != 2 || got[0] != "application/json" {
		t.Fatalf("preferred request media types = %v, want JSON first", got)
	}
	form, err := encodeOpenAPIBody("application/x-www-form-urlencoded", map[string]any{"theme": "dark", "enabled": true})
	if err != nil || string(form) != "enabled=true&theme=dark" {
		t.Fatalf("form fixture = %q, %v; want URL-encoded fields", form, err)
	}
	jsonBody, err := encodeOpenAPIBody("application/json", map[string]any{"theme": "dark"})
	if err != nil || string(jsonBody) != `{"theme":"dark"}` {
		t.Fatalf("JSON fixture = %q, %v", jsonBody, err)
	}
}

func TestOpenAPIRouteClientPreservesDocumentedRedirectStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/after-submit", http.StatusSeeOther)
	}))
	defer server.Close()
	response, err := openAPIRouteClient().Get(server.URL)
	if err != nil {
		t.Fatalf("requesting redirect fixture: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("OpenAPI route client followed redirect and returned %d, want 303", response.StatusCode)
	}
}

func TestOpenAPIResponseBodyMatchesDocumentedMediaType(t *testing.T) {
	response := map[string]any{"content": map[string]any{"application/json": map[string]any{}}}
	if err := openAPIResponseBodyError(response, "application/json; charset=utf-8", []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("valid documented JSON response: %v", err)
	}
	if err := openAPIResponseBodyError(response, "application/json", []byte(`{"ok":`)); err == nil {
		t.Fatal("malformed JSON response passed the documented response check")
	}
	if err := openAPIResponseBodyError(response, "text/plain", []byte("plain response")); err == nil {
		t.Fatal("undocumented response media type passed the check")
	}
	htmlResponse := map[string]any{"content": map[string]any{"text/html": map[string]any{}}}
	if err := openAPIResponseBodyError(htmlResponse, "text/html; charset=utf-8", []byte("<html><body>page</body></html>")); err != nil {
		t.Fatalf("valid documented HTML response: %v", err)
	}
	if err := openAPIResponseBodyError(htmlResponse, "text/html", []byte("not markup")); err == nil {
		t.Fatal("HTML response without document markup passed the check")
	}
}

func TestSSROpenAPIRouteErrors(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		status int
		code   string
	}{
		{http.MethodGet, "/api/v1/route-that-does-not-exist", http.StatusNotFound, "NOT_FOUND"},
		{http.MethodPost, "/api/v1/ip/8.8.8.8", http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED"},
	} {
		res := browserRequest(t, test.method, test.path, http.Header{"Accept": []string{"application/json"}})
		var response struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if res.StatusCode != test.status {
			t.Errorf("%s %s returned %d, want %d", test.method, test.path, res.StatusCode, test.status)
		}
		if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
			t.Errorf("%s %s error response is not JSON: %v", test.method, test.path, err)
		}
		res.Body.Close()
		if response.OK || response.Error != test.code {
			t.Errorf("%s %s error envelope = %#v, want ok=false and %s", test.method, test.path, response, test.code)
		}
	}
}

func TestSSRMetricsServicesRequireTheirOwnBearerTokens(t *testing.T) {
	for _, prefix := range []string{"/server/metrics", "/api/v1/server/metrics", "/api/metrics", "/metrics"} {
		for _, service := range []struct {
			name  string
			token string
		}{
			{name: "prometheus", token: e2ePrometheusToken},
			{name: "grafana", token: e2eGrafanaToken},
			{name: "loki", token: e2eLokiToken},
		} {
			path := prefix + "/" + service.name
			missing := browserRequest(t, http.MethodGet, path, nil)
			missingStatus := missing.StatusCode
			_ = missing.Body.Close()
			if missingStatus != http.StatusUnauthorized {
				t.Errorf("GET %s without a token returned %d, want 401", path, missingStatus)
			}

			header := http.Header{"Authorization": []string{"Bearer " + service.token}}
			valid := browserRequest(t, http.MethodGet, path, header)
			validStatus := valid.StatusCode
			_ = valid.Body.Close()
			if validStatus != http.StatusOK {
				t.Errorf("GET %s with its service token returned %d, want 200", path, validStatus)
			}
		}
	}
}

func TestSSRInvalidAPIInputReturnsBadRequest(t *testing.T) {
	res := browserRequest(t, http.MethodGet, "/api/v1/port/not-a-port", http.Header{"Accept": []string{"application/json"}})
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("GET /api/v1/port/not-a-port returned %d, want 400: %s", res.StatusCode, body)
	}
	var response struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		t.Fatalf("400 response is not JSON: %v", err)
	}
	if response.OK || response.Error != "BAD_REQUEST" {
		t.Errorf("400 error envelope = %#v, want ok=false and BAD_REQUEST", response)
	}
}

func TestSSRSwaggerUISpecURLResolves(t *testing.T) {
	_, page, _ := getBody(t, "/server/docs/swagger", nil)
	specAttr := regexp.MustCompile(`data-spec-url="([^"]+)"`).FindStringSubmatch(page)
	if specAttr == nil {
		t.Fatal("swagger UI page has no data-spec-url attribute")
	}
	parsed, err := url.Parse(specAttr[1])
	if err != nil {
		t.Fatalf("swagger UI data-spec-url %q is not a URL: %v", specAttr[1], err)
	}
	status, body, _ := getBody(t, parsed.Path, http.Header{"Accept": []string{"application/json"}})
	if status != http.StatusOK {
		t.Fatalf("swagger UI points at %s but that path returns %d — the interactive docs cannot load their spec", parsed.Path, status)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("swagger UI spec at %s is not valid JSON: %v", parsed.Path, err)
	}
}

func TestSSRReferencedStaticAssetsAllLoad(t *testing.T) {
	pages := []string{"/", "/server/about", "/server/preferences", "/server/healthz"}
	seen := map[string]bool{}
	for _, page := range pages {
		_, body, _ := getBody(t, page, nil)
		for _, match := range assetRefPattern.FindAllStringSubmatch(body, -1) {
			ref := match[1]
			if !strings.HasPrefix(ref, "/static/") && ref != "/manifest.json" && ref != "/sw.js" {
				continue
			}
			if seen[ref] {
				continue
			}
			seen[ref] = true
			res := browserRequest(t, http.MethodGet, ref, nil)
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("%s references %s which returns %d", page, ref, res.StatusCode)
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no static assets were referenced by any page — the templates are not rendering their head")
	}
}

func TestSSRCrawlFollowsEveryInternalLink(t *testing.T) {
	queue := []string{"/"}
	for _, page := range browserPagePathsForTest(t) {
		queue = append(queue, resolveBrowserPagePath(t, page))
	}
	visited := map[string]bool{}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if visited[current] {
			continue
		}
		visited[current] = true

		res := browserRequest(t, http.MethodGet, current, nil)
		body := ""
		if res.StatusCode == http.StatusOK && strings.Contains(res.Header.Get("Content-Type"), "text/html") {
			buf := make([]byte, 512*1024)
			n, _ := res.Body.Read(buf)
			body = string(buf[:n])
		}
		res.Body.Close()

		if res.StatusCode >= 500 {
			t.Errorf("crawl: %s returned %d", current, res.StatusCode)
			continue
		}
		if res.StatusCode == http.StatusNotFound {
			t.Errorf("crawl: %s is linked from the site but returns 404", current)
			continue
		}
		if body == "" {
			continue
		}
		textStatus, textBody, textHeader := getBody(t, current, http.Header{"Accept": []string{"text/plain"}})
		if textStatus != http.StatusOK {
			t.Errorf("crawl: %s with Accept: text/plain returned %d: %s", current, textStatus, textBody)
		} else if !strings.HasPrefix(strings.ToLower(textHeader.Get("Content-Type")), "text/plain") {
			t.Errorf("crawl: %s with Accept: text/plain returned Content-Type %q", current, textHeader.Get("Content-Type"))
		} else if regexp.MustCompile(`(?i)<(?:!doctype|/?(?:html|body|head)(?:[[:space:]>]))`).MatchString(textBody) {
			t.Errorf("crawl: %s with Accept: text/plain returned HTML markup", current)
		}
		for _, match := range assetRefPattern.FindAllStringSubmatch(body, -1) {
			next, ok := crawlableTarget(match[1])
			if ok && !visited[next] {
				queue = append(queue, next)
			}
		}
	}
	if len(visited) < 5 {
		t.Fatalf("crawl only reached %d pages (%v) — the navigation is not rendering links", len(visited), visited)
	}
}

// crawlableTarget normalizes a link found in rendered HTML and reports
// whether the crawl should follow it. External origins, fragments, static
// assets and binary downloads are all out of scope.
func crawlableTarget(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "mailto:") {
		return "", false
	}
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	if idx := strings.Index(raw, "#"); idx != -1 {
		raw = raw[:idx]
	}
	if raw == "" {
		return "", false
	}
	for _, skip := range []string{"/static/", "/cli/binaries/", "/branding/", "/sw.js", "/manifest.json"} {
		if strings.HasPrefix(raw, skip) {
			return "", false
		}
	}
	return raw, true
}

func TestSSRFormsCarryCSRFTokenAndEnforceIt(t *testing.T) {
	res := browserRequest(t, http.MethodGet, "/", nil)
	body := make([]byte, 512*1024)
	n, _ := res.Body.Read(body)
	res.Body.Close()
	page := string(body[:n])

	mustContain(t, "index.html", page, `action="/server/preferences" method="post"`, "native theme form")
	if csrfFieldPattern.FindStringSubmatch(page) == nil {
		saveArtifact(t, "index.html", []byte(page))
		t.Fatal("theme form has no csrf_token hidden field")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range res.Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil {
		t.Fatal("GET / did not set a csrf_token cookie")
	}

	// A forged POST that carries neither the cookie nor the field must be
	// refused outright.
	forged := browserRequest(t, http.MethodPost, "/server/preferences", http.Header{
		"Content-Type": []string{"application/x-www-form-urlencoded"},
	})
	forged.Body.Close()
	if forged.StatusCode != http.StatusForbidden {
		t.Errorf("POST /server/preferences without a CSRF token returned %d, want 403", forged.StatusCode)
	}
}

func TestSSRPreferencesImportSetsCookiesAndRedirects(t *testing.T) {
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1796688000}`)
	res := browserRequest(t, http.MethodGet, "/server/preferences/sync/import?theme=light&lang=es", http.Header{"Cookie": []string{"cookie_consent=" + consent}})
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("preferences import returned %d, want 303", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/" {
		t.Errorf("preferences import redirected to %q, want /", loc)
	}
	applied := map[string]string{}
	for _, cookie := range res.Cookies() {
		applied[cookie.Name] = cookie.Value
	}
	if applied["theme"] != "light" {
		t.Errorf("import set theme cookie to %q, want light", applied["theme"])
	}
	if applied["lang"] != "es" {
		t.Errorf("import set lang cookie to %q, want es", applied["lang"])
	}

	// An unknown value must be dropped, never applied and never a hard error.
	rejected := browserRequest(t, http.MethodGet, "/server/preferences/sync/import?theme=neon&lang=xx", http.Header{"Cookie": []string{"cookie_consent=" + consent}})
	rejected.Body.Close()
	if rejected.StatusCode != http.StatusSeeOther {
		t.Fatalf("import of unknown values returned %d, want 303", rejected.StatusCode)
	}
	for _, cookie := range rejected.Cookies() {
		if cookie.Name == "theme" || cookie.Name == "lang" {
			t.Errorf("import applied unknown preference %s=%s", cookie.Name, cookie.Value)
		}
	}
}

func TestSSRRendersRequestedLanguage(t *testing.T) {
	status, body, _ := getBody(t, "/", http.Header{"Cookie": []string{"lang=es"}})
	if status != http.StatusOK {
		t.Fatalf("GET / with lang=es returned %d, want 200", status)
	}
	mustContain(t, "index-es.html", body, `<html lang="es"`, "Spanish lang attribute")
	if strings.Contains(body, "Your public IP</h1>") {
		saveArtifact(t, "index-es.html", []byte(body))
		t.Error("Spanish page still renders the English heading")
	}
	mustContain(t, "index-es.html", body, "Tu IP pública</h1>", "Spanish localized homepage title")
}

func TestSSRDefaultCurlExampleUsesConsentedWidgetPreference(t *testing.T) {
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	header := http.Header{"Cookie": []string{"cookie_consent=" + consent + "; ipgaze_pref_widget=country"}}
	status, body, _ := getBody(t, "/", header)
	decodedBody := html.UnescapeString(body)
	command := regexp.MustCompile(`<code id="command">([^<]*)</code>`).FindStringSubmatch(decodedBody)
	if status != http.StatusOK || len(command) < 2 || !strings.HasPrefix(command[1], "curl -q -LSsf -4 '") || !strings.Contains(command[1], "/country'") {
		t.Fatalf("SSR default curl example did not reflect the consented country preference: status=%d, command=%q", status, command)
	}
}

func TestSSRHealthEndpointNegotiatesJSON(t *testing.T) {
	status, body, header := getBody(t, "/server/healthz", http.Header{"Accept": []string{"application/json"}})
	if status != http.StatusOK {
		t.Fatalf("GET /server/healthz returned %d, want 200", status)
	}
	if ct := header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("health JSON Content-Type is %q", ct)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("health response is not valid JSON: %v", err)
	}
	if payload["status"] == nil {
		t.Errorf("health JSON has no status field: %v", payload)
	}
}
