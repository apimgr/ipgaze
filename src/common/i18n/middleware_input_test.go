package i18n

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestLanguageMiddlewareTrimsQueryBeforeCookiePersistence(t *testing.T) {
	SetLanguageConfig("en", SupportedLocales)
	t.Cleanup(func() { SetLanguageConfig("en", DefaultLocales()) })
	var handler http.Handler = LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Lang", LangFromContext(r.Context()))
	}))
	request := httptest.NewRequest(http.MethodGet, "/?lang=%20fr%20", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Header().Get("X-Lang") != "fr" {
		t.Fatalf("language = %q, want fr", response.Header().Get("X-Lang"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" && cookie.Value == "fr" {
			return
		}
	}
	t.Fatal("trimmed query locale was not persisted as fr")
}
