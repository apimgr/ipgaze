package publicjson

import (
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"unicode/utf8"
)

type responseFixture struct {
	Visible string `json:"visible"`
	Secret  string `json:"secret" sensitive:"true"`
	Private string `json:"private" private:"true"`
	Key     string `json:"private_key"`
	Debug   string `json:"_debug"`
	Hidden  string
	Link    string `json:"link_url"`
	Message string `json:"message"`
	Stack   string `json:"stack"`
}

type responseAddressFixture struct {
	IP      net.IP       `json:"ip"`
	Decimal *json.Number `json:"decimal"`
}

func TestMarshalPreservesTextMarshaledIPAndJSONNumber(t *testing.T) {
	decimal := json.Number("12345")
	encoded, err := Marshal(responseAddressFixture{IP: net.ParseIP("127.0.0.1"), Decimal: &decimal}, false)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if string(value["ip"]) != `"127.0.0.1"` || string(value["decimal"]) != "12345" {
		t.Fatalf("serialized text values changed: ip=%s decimal=%s", value["ip"], value["decimal"])
	}
}

func TestMarshalPreservesBigIntegerJSONNumber(t *testing.T) {
	encoded, err := Marshal(map[string]any{"ip_decimal": big.NewInt(16909060)}, false)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]json.Number
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if value["ip_decimal"] != json.Number("16909060") {
		t.Fatalf("ip_decimal = %q, want numeric JSON value 16909060", value["ip_decimal"])
	}
}

func TestMarshalAllowListsAndSanitizesPublicFields(t *testing.T) {
	encoded, err := Marshal(responseFixture{
		Visible: "10.0.0.4 is private",
		Secret:  "secret-value",
		Private: "private-value",
		Key:     "secret-key-material",
		Debug:   "debug-only",
		Hidden:  "not-json-tagged",
		Link:    "https://example.test/view?Token=secret&tab=one",
		Message: strings.Repeat("m", 220),
		Stack:   strings.Repeat("s", 2100),
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if value["visible"] != "[redacted] is private" || value["secret"] != "xxxxx" || value["private"] != "xxxxx" || value["private_key"] != "xxxxx" {
		t.Fatalf("sanitized values = %#v", value)
	}
	if _, exists := value["_debug"]; exists {
		t.Fatal("production response retained _debug")
	}
	if _, exists := value["Hidden"]; exists {
		t.Fatal("response included a field without an explicit JSON tag")
	}
	if strings.Contains(value["link_url"].(string), "secret") || !strings.Contains(value["link_url"].(string), "tab=one") {
		t.Fatalf("URL query was not selectively sanitized: %q", value["link_url"])
	}
	if len(value["message"].(string)) != 200 || len(value["stack"].(string)) != 2048 {
		t.Fatalf("field limits = message:%d stack:%d", len(value["message"].(string)), len(value["stack"].(string)))
	}
}

func TestMarshalKeepsExplicitDebugFieldsAndAuthorizedOwnerToken(t *testing.T) {
	encoded, err := Marshal(map[string]any{
		"_debug":       map[string]any{"http_status": 400},
		"token":        "must-be-redacted",
		"owner_token":  "one-time-authorized-value",
		"linked_token": "one-time-linked-value",
		"form_token":   "one-time-form-value",
		"review_token": "one-time-review-value",
		"accessToken":  "must-also-be-redacted",
		"token_hash":   "must-not-be-public",
		"site_key":     "public-captcha-site-key",
		"path":         "/var/lib/ipgaze/server.yml",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if value["owner_token"] != "one-time-authorized-value" {
		t.Fatalf("authorized token response changed: %#v", value["owner_token"])
	}
	for _, field := range []string{"linked_token", "form_token", "review_token"} {
		if !strings.HasPrefix(value[field].(string), "one-time-") {
			t.Fatalf("authorized one-time %s response changed: %#v", field, value[field])
		}
	}
	for _, field := range []string{"token", "accessToken", "token_hash"} {
		if value[field] != "xxxxx" {
			t.Fatalf("sensitive %s field was not redacted: %#v", field, value[field])
		}
	}
	if value["site_key"] != "public-captcha-site-key" {
		t.Fatalf("public site key was redacted: %#v", value["site_key"])
	}
	if value["path"] != "[redacted]" {
		t.Fatalf("filesystem path was not redacted: %#v", value["path"])
	}
	if _, exists := value["_debug"]; !exists {
		t.Fatal("debug response omitted explicitly tagged diagnostic field")
	}
}

func TestMarshalPreservesSensitiveNamedOpenAPISchemaProperty(t *testing.T) {
	encoded, err := Marshal(map[string]any{
		"properties": map[string]any{
			"token": map[string]any{"type": "string", "description": "Bearer token"},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"token"`) || !strings.Contains(string(encoded), `"type": "string"`) {
		t.Fatalf("schema property was redacted: %s", encoded)
	}
}

func TestMarshalPreservesOpenAPIPathsWithSensitiveSegments(t *testing.T) {
	encoded, err := Marshal(map[string]any{
		"paths": map[string]any{
			"/api/v1/server/preferences/tokens/{id}": map[string]any{
				"get": map[string]any{
					"operationId": "v1TokenGet",
					"extensions":  map[string]any{"api_token": "credential-value"},
				},
			},
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	operation := document.Paths["/api/v1/server/preferences/tokens/{id}"]["get"]
	if operation["operationId"] != "v1TokenGet" {
		t.Fatalf("OpenAPI path was redacted: %#v", document.Paths)
	}
	extensions := operation["extensions"].(map[string]any)
	if extensions["api_token"] != "xxxxx" {
		t.Fatalf("credential in OpenAPI path data was not redacted: %#v", extensions)
	}
}

func TestMarshalStringLimitsUseCharactersExceptStackBytes(t *testing.T) {
	encoded, err := Marshal(map[string]any{
		"message":  strings.Repeat("é", 201),
		"link_url": "https://example.test/" + strings.Repeat("é", 250),
		"stack":    strings.Repeat("é", 1100),
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]string
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if utf8.RuneCountInString(value["message"]) != 200 || utf8.RuneCountInString(value["link_url"]) != 256 || len(value["stack"]) > 2048 {
		t.Fatalf("string limits = message:%d url:%d stack:%d", utf8.RuneCountInString(value["message"]), utf8.RuneCountInString(value["link_url"]), len(value["stack"]))
	}
}
