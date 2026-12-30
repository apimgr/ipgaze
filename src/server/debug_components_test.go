package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestDebugComponentsRequiresOperatorTokenAndUsesSharedPageShell(t *testing.T) {
	t.Setenv("DEBUG", "true")
	srv := testServer()
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{RuntimeEndpoints: true}}})
	srv.SetOperatorToken("debug-components-token")
	handler := srv.Handler()
	ts := httptest.NewServer(handler)
	defer ts.Close()

	_, status, err := httpGetBearer(ts.URL+"/debug/components?theme=light&dir=rtl&lang=es", "text/html", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated component gallery status = %d, want %d", status, http.StatusUnauthorized)
	}

	body, status, err := httpGetBearer(ts.URL+"/debug/components?theme=light&dir=rtl&lang=es", "text/html", "", "debug-components-token")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("authenticated component gallery status = %d, want %d; body=%q", status, http.StatusOK, body)
	}
	trimmedBody, trimmedStatus, err := httpGetBearer(ts.URL+"/debug/components?theme=%20light%20&dir=%20rtl%20&lang=es", "text/html", "", "debug-components-token")
	if err != nil {
		t.Fatal(err)
	}
	if trimmedStatus != http.StatusOK || !strings.Contains(trimmedBody, `<html lang="es" dir="rtl" class="theme-light"`) {
		t.Fatalf("trimmed component settings = (%d, %q), want a light RTL page", trimmedStatus, trimmedBody)
	}
	for _, want := range []string{
		`<html lang="es" dir="rtl" class="theme-light"`,
		`<main id="main-content" role="main" class="site-main`,
		`<h1 class="page-title">Galería de componentes</h1>`,
		`class="component-gallery-variant theme-dark" dir="ltr"`,
		`class="component-gallery-variant theme-dark" dir="rtl"`,
		`class="component-gallery-variant theme-light" dir="ltr"`,
		`class="component-gallery-variant theme-light" dir="rtl"`,
		`<h2 id="gallery-dark-ltr-buttons">Botones</h2>`,
		`<h2 id="gallery-light-rtl-ip-lookup">Detalles de tu IP</h2>`,
		`id="gallery-dark-rtl-ip-address">203.0.113.42</code>`,
		`Sin resultados`,
		`class="btn btn-primary"`,
		`class="toggle-track"`,
		`class="badge badge-warning"`,
		`class="table-wrapper"`,
		`class="hub-link"`,
		`>Deshabilitado</span>`,
		`>Pequeño</span>`,
		`>Cerrar</button>`,
		`<th scope="col" aria-sort="ascending">Nombre</th><th scope="col">Estado</th>`,
		`>Valor de ejemplo</td>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("component gallery does not contain %q", want)
		}
	}
	for _, untranslated := range []string{
		"Component gallery",
		"Dark theme · left to right",
		"Light theme · right to left",
		"Buttons",
		"Default input",
		"This value is invalid.",
		"Informational site banner.",
		"Disabled",
		"Small",
		"Close",
		"Name",
		"Status",
		"Example",
	} {
		if strings.Contains(body, untranslated) {
			t.Errorf("component gallery contains untranslated copy %q", untranslated)
		}
	}
}

func TestDebugVarsReturnsIndentedJSON(t *testing.T) {
	server := &Server{}
	recorder := httptest.NewRecorder()
	server.handleDebugVars(recorder, httptest.NewRequest(http.MethodGet, "/debug/vars", nil))

	if got := recorder.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	body := recorder.Body.Bytes()
	if !json.Valid(body) {
		t.Fatalf("debug vars body is invalid JSON: %q", body)
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(body, &values); err != nil {
		t.Fatalf("decode debug vars: %v", err)
	}
	if _, exists := values["cmdline"]; exists {
		t.Fatal("debug vars must omit the cmdline entry")
	}
	if !strings.Contains(string(body), "\n  ") {
		t.Fatalf("debug vars JSON is not indented: %q", body)
	}
	if len(body) == 0 || body[len(body)-1] != '\n' || (len(body) > 1 && body[len(body)-2] == '\n') {
		t.Fatalf("debug vars body must end with exactly one newline: %q", body)
	}
}

func TestDebugPprofSymbolRegistersGetAndPost(t *testing.T) {
	t.Setenv("DEBUG", "true")
	srv := testServer()
	srv.SetConfig(&config.AppConfig{Server: config.ServerConfig{Debug: config.DebugConfig{Pprof: true}}})
	srv.SetOperatorToken("debug-symbol-token")
	handler := srv.Handler()

	methods := make(map[string]bool)
	for _, route := range srv.RegisteredAPIRoutes() {
		if route.Path == "/debug/pprof/symbol" {
			methods[route.Method] = true
		}
	}
	if !methods[http.MethodGet] || !methods[http.MethodPost] {
		t.Fatalf("registered pprof symbol methods = %v, want GET and POST", methods)
	}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request := httptest.NewRequest(method, "/debug/pprof/symbol", strings.NewReader("0x0\n"))
		request.Header.Set("Authorization", "Bearer debug-symbol-token")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Errorf("%s /debug/pprof/symbol status = %d, want %d", method, recorder.Code, http.StatusOK)
		}
	}
}
