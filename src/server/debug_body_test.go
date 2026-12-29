package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/common/i18n"
)

func TestRespondJSONUsesTranslatedMarshalFailure(t *testing.T) {
	request := httptest.NewRequest("GET", "/debug", nil)
	request = request.WithContext(i18n.WithLang(request.Context(), "fr"))
	response := httptest.NewRecorder()

	respondJSON(response, request, 200, make(chan int))

	if response.Code != 500 || !strings.Contains(response.Body.String(), "Erreur interne du serveur") {
		t.Fatalf("response = %d %q, want localized 500", response.Code, response.Body.String())
	}
}

func TestSanitizeDebugBodyRedactsJSONCredentials(t *testing.T) {
	body := []byte(`{"access_token":"token-secret","profile":{"password":"pass-secret","key":"generic-key-secret","message":"Bearer bearer-secret; token=inline-secret; key=inline-key-secret; client_key=inline-client-key-secret"},"visible":"hello"}`)
	got := sanitizeDebugBody("application/json; charset=utf-8", body)
	for _, secret := range []string{"token-secret", "pass-secret", "generic-key-secret", "bearer-secret", "inline-secret", "inline-key-secret", "inline-client-key-secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("sanitized JSON body contains %q: %s", secret, got)
		}
	}
	for _, expected := range []string{`"access_token":"xxxxx"`, `"password":"xxxxx"`, `"key":"xxxxx"`, "client_key=xxxxx", `"visible":"hello"`} {
		if !strings.Contains(got, expected) {
			t.Errorf("sanitized JSON body missing %q: %s", expected, got)
		}
	}
}

func TestSanitizeDebugBodyRedactsFormAndOmitsUnknownFormats(t *testing.T) {
	form := sanitizeDebugBody("application/x-www-form-urlencoded", []byte("username=alice&api_key=secret-value"))
	if strings.Contains(form, "secret-value") || !strings.Contains(form, "api_key=xxxxx") {
		t.Fatalf("sanitized form body = %q, expected credential redaction", form)
	}

	unsupported := sanitizeDebugBody("text/plain", []byte("password=secret-value"))
	if strings.Contains(unsupported, "secret-value") || !strings.Contains(unsupported, "body omitted") {
		t.Fatalf("unsupported body = %q, expected a safe omission marker", unsupported)
	}
}
