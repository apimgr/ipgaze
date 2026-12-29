package i18n

import (
	"net/http/httptest"
	"testing"
)

func TestDetectLocaleTrimsQueryText(t *testing.T) {
	SetLanguageConfig("en", SupportedLocales)
	t.Cleanup(func() { SetLanguageConfig("en", DefaultLocales()) })
	request := httptest.NewRequest("GET", "/?lang=%20fr%20", nil)
	if got := DetectLocale(request); got != "fr" {
		t.Fatalf("DetectLocale() = %q, want trimmed query locale fr", got)
	}
}
