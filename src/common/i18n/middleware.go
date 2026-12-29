package i18n

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/ipgaze/src/common/privacysignal"
)

// LanguageMiddleware detects the request locale using the priority chain
// defined in AI.md PART 30:
//
//  1. ?lang= query parameter (sets a persistent cookie only with consent)
//  2. lang cookie (1-year persistence)
//  3. Accept-Language HTTP header (best supported match)
//  4. Default: "en"
//
// The resolved locale is stored in the request context via WithLang so that
// downstream handlers can call LangFromContext or T(ctx, key).
func LanguageMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := DetectLocale(r)
		if r.Method != http.MethodHead && hasPreferencesConsent(r) {
			if queryLang := strings.TrimSpace(r.URL.Query().Get("lang")); IsEnabled(queryLang) {
				SetLangCookie(w, r, queryLang)
			}
		}
		next.ServeHTTP(w, r.WithContext(WithLang(r.Context(), lang)))
	})
}

func hasPreferencesConsent(r *http.Request) bool {
	if privacysignal.OptedOut(r) {
		return false
	}
	cookie, err := r.Cookie("cookie_consent")
	if err != nil || cookie.Value == "" {
		return false
	}
	value, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return false
	}
	var consent struct {
		Preferences bool `json:"preferences"`
	}
	return json.Unmarshal([]byte(value), &consent) == nil && consent.Preferences
}
