package setup

import (
	"bufio"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/ipgaze/src/client/paths"
	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/i18n"
)

func TestTestConnection_ValidatesAutodiscoverAndHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("Accept-Language = %q, want fr", got)
		}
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

	msg := testConnection(server.URL, "token-value", "fr")()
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

func TestLocalizedErrorMessageMapsSetupControlErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		key  string
	}{
		{name: "cancelled", err: ErrSetupCancelled, key: "cli.setup_cancelled"},
		{name: "GUI unavailable", err: errGUIUnavailable, key: "gui.err_launch"},
		{name: "no interactive setup", err: errNoInteractiveSetup, key: "client.err_headless"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := LocalizedErrorMessage("fr", tc.err), i18n.Translate("fr", tc.key); got != want {
				t.Errorf("LocalizedErrorMessage() = %q, want %q", got, want)
			}
		})
	}
}

func TestLocalizedErrorMessageHidesTechnicalSetupDetails(t *testing.T) {
	cause := errors.New("dial tcp /private/config: secret detail")
	got := LocalizedErrorMessage("fr", setupError("fr", "errors.server_error", cause))
	want := i18n.Translate("fr", "errors.server_error")
	if got != want {
		t.Fatalf("LocalizedErrorMessage() = %q, want generic localized error %q", got, want)
	}
	if strings.Contains(got, "private/config") || strings.Contains(got, "secret detail") {
		t.Fatalf("localized setup error exposed technical details: %q", got)
	}
	if got := LocalizedErrorMessage("fr", cause); got != want {
		t.Errorf("untyped setup error = %q, want generic localized error %q", got, want)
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

func TestSetupModel_SpaceTogglesDefaultCheckbox(t *testing.T) {
	m := newSetupModel("en", wizardPalette())
	m.focus = focusDefault
	next, _ := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeySpace, Text: " "}))
	updated, ok := next.(setupModel)
	if !ok {
		t.Fatalf("Update returned %T, want setupModel", next)
	}
	if !updated.setDefault {
		t.Error("space on the default checkbox should toggle it on")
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
	for _, want := range []string{"Server URL", "API Token", "Save to config", "Set as default server", "Test Connection"} {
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
		{name: "narrow terminal uses inline prompts", env: display.DisplayEnv{IsTerminal: true, Cols: 39}, want: SetupModeInline},
		{name: "dumb terminal uses inline prompts", env: display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}, want: SetupModeInline},
		{name: "GUI override requires support", override: "gui", env: display.DisplayEnv{HasDisplay: true}, want: SetupModeError, wantErr: errGUIUnavailable},
		{name: "TUI override requires terminal", override: "tui", want: SetupModeError, wantErr: errNoInteractiveSetup},
		{name: "narrow TUI override uses inline prompts", override: "tui", env: display.DisplayEnv{IsTerminal: true, Cols: 39}, want: SetupModeInline},
		{name: "dumb TUI override is unavailable", override: "tui", env: display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}, want: SetupModeError, wantErr: errNoInteractiveSetup},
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

func TestCanRunInlineWizardRequiresBothTerminals(t *testing.T) {
	if canRunInlineWizard(false, true) || canRunInlineWizard(true, false) {
		t.Fatal("inline setup must reject a missing stdin or stdout terminal")
	}
	if !canRunInlineWizard(true, true) {
		t.Fatal("inline setup should run when stdin and stdout are terminals")
	}
}

func TestPromptYesNoUsesConfiguredBooleanParser(t *testing.T) {
	for _, test := range []struct {
		answer string
		def    bool
		want   bool
	}{
		{answer: "y\n", def: false, want: true},
		{answer: "n\n", def: true, want: false},
		{answer: "\n", def: true, want: true},
	} {
		var output strings.Builder
		got, err := promptYesNo(bufio.NewReader(strings.NewReader(test.answer)), &output, "answer: ", test.def, "en")
		if err != nil || got != test.want {
			t.Errorf("promptYesNo(%q, default %t) = %t, %v; want %t", test.answer, test.def, got, err, test.want)
		}
	}
}

func TestApplyWizardResultPersistence(t *testing.T) {
	redirectConfigDir(t)
	defaultPath := filepath.Join(paths.ConfigDir(), "default", "cli.yml")
	profilePath := filepath.Join(paths.ConfigDir(), "profiles", "work.yml")
	defaultConfig := &CLIConfig{Server: ServerConfig{Primary: "https://old.example"}, Auth: AuthConfig{Token: "old-default"}}
	profileConfig := &CLIConfig{Server: ServerConfig{Primary: "https://profile-old.example"}, Auth: AuthConfig{Token: "old-profile"}}
	if err := SaveCLIConfigToFile(defaultConfig, defaultPath); err != nil {
		t.Fatal(err)
	}
	if err := SaveCLIConfigToFile(profileConfig, profilePath); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadCLIConfigFrom(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyWizardResult(cfg, profilePath, defaultPath, "https://new.example", "token-value", true, true); err != nil {
		t.Fatalf("applyWizardResult(): %v", err)
	}
	for _, path := range []string{profilePath, defaultPath} {
		loaded, loadErr := LoadCLIConfigFrom(path)
		if loadErr != nil {
			t.Fatalf("LoadCLIConfigFrom(%q): %v", path, loadErr)
		}
		if loaded.Server.Primary != "https://new.example" || loaded.Auth.Token != "token-value" {
			t.Errorf("config %q = server %q token %q, want selected values", path, loaded.Server.Primary, loaded.Auth.Token)
		}
	}
}

func TestApplyWizardResultSaveDisabledWritesNothing(t *testing.T) {
	redirectConfigDir(t)
	defaultPath := filepath.Join(paths.ConfigDir(), "default", "cli.yml")
	profilePath := filepath.Join(paths.ConfigDir(), "profiles", "work.yml")
	profileConfig := &CLIConfig{Server: ServerConfig{Primary: "https://old.example"}}
	if err := SaveCLIConfigToFile(profileConfig, profilePath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCLIConfigFrom(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyWizardResult(cfg, profilePath, defaultPath, "https://new.example", "", false, true); err != nil {
		t.Fatalf("applyWizardResult(): %v", err)
	}
	after, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("save-disabled setup modified the active profile")
	}
	if _, err := os.Stat(defaultPath); !os.IsNotExist(err) {
		t.Fatalf("save-disabled setup created the default config, stat error = %v", err)
	}
	if cfg.Server.Primary != "https://new.example" {
		t.Fatalf("in-memory server = %q, want run-only server", cfg.Server.Primary)
	}
}

func TestApplyWizardResultDefaultPathWritesOnce(t *testing.T) {
	redirectConfigDir(t)
	path := paths.ConfigFile()
	cfg := &CLIConfig{}
	if err := applyWizardResult(cfg, path, path, "https://new.example", "", true, true); err != nil {
		t.Fatalf("applyWizardResult(): %v", err)
	}
	loaded, err := LoadCLIConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Primary != "https://new.example" {
		t.Fatalf("default server = %q, want new server", loaded.Server.Primary)
	}
}

func TestApplyWizardResultDoesNotWriteDefaultWithoutSelection(t *testing.T) {
	redirectConfigDir(t)
	defaultPath := filepath.Join(paths.ConfigDir(), "default", "cli.yml")
	profilePath := filepath.Join(paths.ConfigDir(), "profiles", "work.yml")
	defaultConfig := &CLIConfig{Server: ServerConfig{Primary: "https://default.example"}, Auth: AuthConfig{Token: "default-token"}}
	profileConfig := &CLIConfig{Server: ServerConfig{Primary: "https://profile.example"}, Auth: AuthConfig{Token: "old-token"}}
	if err := SaveCLIConfigToFile(defaultConfig, defaultPath); err != nil {
		t.Fatal(err)
	}
	if err := SaveCLIConfigToFile(profileConfig, profilePath); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCLIConfigFrom(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyWizardResult(cfg, profilePath, defaultPath, "https://new.example", "", true, false); err != nil {
		t.Fatalf("applyWizardResult(): %v", err)
	}
	loadedDefault, err := LoadCLIConfigFrom(defaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if loadedDefault.Server.Primary != "https://default.example" || loadedDefault.Auth.Token != "default-token" {
		t.Fatalf("default config changed unexpectedly: server=%q token=%q", loadedDefault.Server.Primary, loadedDefault.Auth.Token)
	}
	loadedProfile, err := LoadCLIConfigFrom(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if loadedProfile.Server.Primary != "https://new.example" || loadedProfile.Auth.Token != "" {
		t.Fatalf("profile config = server %q token %q, want new server and cleared auth.token", loadedProfile.Server.Primary, loadedProfile.Auth.Token)
	}
}

func TestSaveCLIConfigSetRollsBackFilesOnFailure(t *testing.T) {
	redirectConfigDir(t)
	firstPath := filepath.Join(paths.ConfigDir(), "first.yml")
	secondPath := filepath.Join(paths.ConfigDir(), "second.yml")
	firstOriginal := &CLIConfig{Server: ServerConfig{Primary: "https://first-old.example"}}
	secondOriginal := &CLIConfig{Server: ServerConfig{Primary: "https://second-old.example"}}
	if err := SaveCLIConfigToFile(firstOriginal, firstPath); err != nil {
		t.Fatal(err)
	}
	if err := SaveCLIConfigToFile(secondOriginal, secondPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(firstPath, 0o640); err != nil {
		t.Fatal(err)
	}
	firstBefore, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	secondBefore, err := os.ReadFile(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	firstUpdated := &CLIConfig{Server: ServerConfig{Primary: "https://first-new.example"}}
	secondUpdated := &CLIConfig{Server: ServerConfig{Primary: "https://second-new.example"}}
	calls := 0
	err = saveCLIConfigSetWith([]configWrite{{path: firstPath, cfg: firstUpdated}, {path: secondPath, cfg: secondUpdated}}, func(cfg *CLIConfig, path string) error {
		calls++
		if calls == 2 {
			return errors.New("simulated second-file failure")
		}
		return SaveCLIConfigToFile(cfg, path)
	})
	if err == nil {
		t.Fatal("saveCLIConfigSetWith() succeeded after the injected second-file failure")
	}
	firstAfter, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	secondAfter, err := os.ReadFile(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstAfter) != string(firstBefore) || string(secondAfter) != string(secondBefore) {
		t.Fatal("configuration set was not restored after the second-file failure")
	}
	firstInfo, err := os.Stat(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := firstInfo.Mode().Perm(); got != 0o640 {
		t.Fatalf("rolled-back config mode = %04o, want original mode 0640", got)
	}
}
