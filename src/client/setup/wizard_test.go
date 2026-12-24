package setup

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/i18n"
)

func TestTestConnection_ValidatesAutodiscoverAndHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"ipgaze","version":"1.2.3","api":{"current_version":"v2"}}}`))
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer token-value" {
			t.Errorf("Authorization = %q, want supplied bearer token", got)
		}
		if r.URL.Path == "/api/v2/server/auth/check" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path != "/api/v2/server/healthz" {
			t.Errorf("request path = %q, want health or auth-check endpoint", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	msg := testConnection(server.URL, "token-value", "en")()
	result, ok := msg.(testResultMsg)
	if !ok {
		t.Fatalf("testConnection result type = %T, want testResultMsg", msg)
	}
	if result.err != nil {
		t.Fatalf("testConnection error = %v", result.err)
	}
	if result.serverName != "ipgaze" || result.version != "1.2.3" {
		t.Errorf("testConnection result = (%q, %q), want (ipgaze, 1.2.3)", result.serverName, result.version)
	}
}

func TestTestConnection_RejectsOtherProject(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other","version":"1.2.3"}}`))
	}))
	defer server.Close()

	msg := testConnection(server.URL, "", "en")()
	result, ok := msg.(testResultMsg)
	if !ok || result.err == nil {
		t.Fatalf("testConnection = %#v, want rejection of a different project", msg)
	}
}

func TestTestConnection_TranslatesAuthorizationErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "", http.StatusUnauthorized)
	}))
	defer server.Close()

	msg := testConnection(server.URL, "", "fr")()
	result, ok := msg.(testResultMsg)
	if !ok {
		t.Fatalf("testConnection result type = %T, want testResultMsg", msg)
	}
	if result.err == nil || result.err.Error() != i18n.Translate("fr", "errors.unauthorized") {
		t.Fatalf("testConnection error = %v, want localized authorization error", result.err)
	}
}

func TestSetupModel_ServerURLNormalisation(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"  ", ""},
		{"example.com", "https://example.com"},
		{"https://example.com/", "https://example.com"},
		{"http://localhost:8080", "http://localhost:8080"},
	}
	for _, tc := range cases {
		m := newSetupModel("en", wizardPalette())
		m.inputs[focusServer].value = tc.in
		if got := m.serverURL(); got != tc.want {
			t.Errorf("serverURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSetupModel_InvalidURLIsRejected(t *testing.T) {
	m := newSetupModel("en", wizardPalette())
	m.inputs[focusServer].value = "not a url"
	next, cmd := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	updated, ok := next.(setupModel)
	if !ok {
		t.Fatalf("Update returned %T, want setupModel", next)
	}
	if cmd != nil {
		t.Error("an invalid URL must not start a connection test")
	}
	if updated.validErr == "" {
		t.Error("an invalid URL must set a validation message")
	}
}

func TestSetupModel_SpaceTogglesSaveCheckbox(t *testing.T) {
	m := newSetupModel("en", wizardPalette())
	m.focus = focusSave
	next, _ := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeySpace, Text: " "}))
	updated, ok := next.(setupModel)
	if !ok {
		t.Fatalf("Update returned %T, want setupModel", next)
	}
	if updated.saveToCfg {
		t.Error("space on the save checkbox should toggle it off")
	}
}

func TestSetupModel_EscapeCancels(t *testing.T) {
	m := newSetupModel("en", wizardPalette())
	next, _ := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
	updated, ok := next.(setupModel)
	if !ok {
		t.Fatalf("Update returned %T, want setupModel", next)
	}
	if !updated.cancelled {
		t.Error("esc should cancel the wizard")
	}
}

func TestTextField_MaskedViewHidesValue(t *testing.T) {
	f := textField{value: "secret", masked: true}
	if got := f.View(); got == "secret" {
		t.Error("a masked field must not render its value")
	}
	if f.Value() != "secret" {
		t.Errorf("Value() = %q, want the unmasked text", f.Value())
	}
}

func TestTextField_BackspaceIsRuneSafe(t *testing.T) {
	f := textField{value: "héllo"}
	f.handleKey(tea.KeyPressMsg(tea.Key{Code: tea.KeyBackspace}))
	if f.Value() != "héll" {
		t.Errorf("after backspace: %q, want %q", f.Value(), "héll")
	}
}

func TestTextField_CharLimitEnforced(t *testing.T) {
	f := textField{charLimit: 3}
	f.handleKey(tea.KeyPressMsg(tea.Key{Text: "abc"}))
	f.handleKey(tea.KeyPressMsg(tea.Key{Text: "d"}))
	if f.Value() != "abc" {
		t.Errorf("charLimit not enforced: %q", f.Value())
	}
}

func TestSetupModel_ViewRendersLabels(t *testing.T) {
	view := newSetupModel("en", wizardPalette()).View().Content
	for _, want := range []string{"Server URL", "API Token", "Test Connection"} {
		if !strings.Contains(view, want) {
			t.Errorf("wizard view missing %q:\n%s", want, view)
		}
	}
}

func TestSetupModel_UsesASCIIStatusSymbolsWhenUnicodeDisabled(t *testing.T) {
	m := newSetupModelWithUnicode("en", wizardPalette(), false)
	m.validErr = "invalid server"
	view := m.View().Content
	if !strings.Contains(view, "[ERR] invalid server") {
		t.Errorf("wizard did not render ASCII error symbol:\n%s", view)
	}
	m.validErr = ""
	m.serverMsg = "connected"
	view = m.View().Content
	if !strings.Contains(view, "[OK] connected") {
		t.Errorf("wizard did not render ASCII success symbol:\n%s", view)
	}
}

func TestSelectSetupModeHonorsOverridesAndRemoteSessions(t *testing.T) {
	cases := []struct {
		name     string
		override string
		env      display.DisplayEnv
		gui      bool
		want     SetupMode
		wantErr  error
	}{
		{name: "local display prefers GUI", env: display.DisplayEnv{HasDisplay: true, IsTerminal: true}, gui: true, want: SetupModeGUI},
		{name: "remote display uses TUI", env: display.DisplayEnv{HasDisplay: true, IsTerminal: true, IsSSH: true}, gui: true, want: SetupModeTUI},
		{name: "GUI override requires support", override: "gui", env: display.DisplayEnv{HasDisplay: true}, want: SetupModeError, wantErr: errGUIUnavailable},
		{name: "TUI override requires terminal", override: "tui", want: SetupModeError, wantErr: errNoInteractiveSetup},
		{name: "terminal without display uses TUI", env: display.DisplayEnv{IsTerminal: true}, want: SetupModeTUI},
		{name: "headless cannot run setup", want: SetupModeError, wantErr: errNoInteractiveSetup},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectSetupModeFor(tc.override, tc.env, tc.gui)
			if got != tc.want {
				t.Errorf("selectSetupModeFor() = %v, want %v", got, tc.want)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("selectSetupModeFor() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
