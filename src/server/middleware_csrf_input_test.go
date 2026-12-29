package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCSRFMiddlewareTrimsSubmittedTokens(t *testing.T) {
	cfg := csrfTestConfig()
	handler := CSRFMiddleware(cfg, false, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	token := mustGenerateTestCSRFToken(t, cfg, "")

	for _, test := range []struct {
		name string
		make func() *http.Request
	}{
		{
			name: "header",
			make: func() *http.Request {
				request := httptest.NewRequest(http.MethodPost, "/submit", nil)
				request.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
				request.Header.Set(cfg.HeaderName, " \t"+token+" \t")
				return request
			},
		},
		{
			name: "form",
			make: func() *http.Request {
				form := url.Values{cfg.FormField: {" \t" + token + " \t"}}
				request := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader(form.Encode()))
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				request.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token})
				return request
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, test.make())
			if response.Code != http.StatusOK {
				t.Fatalf("padded CSRF token status = %d, want %d", response.Code, http.StatusOK)
			}
		})
	}
}
