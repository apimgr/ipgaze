package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"image/color"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/apimgr/ipgaze/src/client/api"

	"github.com/apimgr/ipgaze/src/client/gui"
	"github.com/apimgr/ipgaze/src/client/paths"
	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/httpretry"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/terminal"
	"github.com/apimgr/ipgaze/src/common/theme"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/apimgr/ipgaze/src/config"
	"golang.org/x/term"
)

// ErrSetupCancelled is returned when the user aborts the setup wizard.
var ErrSetupCancelled = errors.New("setup cancelled")

// errGUIUnavailable means GUI mode was requested but this binary or session
// cannot open a native graphical interface.
var errGUIUnavailable = errors.New("GUI support is unavailable for this platform or session")

// errNoInteractiveSetup is returned when stdin and stdout are not terminals
// and no graphical display is available for the setup wizard.
var errNoInteractiveSetup = errors.New("no interactive terminal or display is available; configure server.primary in cli.yml")

// LocalizedErrorMessage maps setup control-flow errors to the selected locale.
func LocalizedErrorMessage(lang string, err error) string {
	switch {
	case errors.Is(err, ErrSetupCancelled):
		return i18n.Translate(lang, "cli.setup_cancelled")
	case errors.Is(err, errGUIUnavailable):
		return i18n.Translate(lang, "gui.err_launch")
	case errors.Is(err, errNoInteractiveSetup):
		return i18n.Translate(lang, "client.err_headless")
	default:
		if err == nil {
			return ""
		}
		var localized *localizedSetupError
		if errors.As(err, &localized) {
			return localized.message
		}
		return i18n.Translate(lang, "errors.server_error")
	}
}

type localizedSetupError struct {
	message string
	cause   error
}

func (e *localizedSetupError) Error() string { return e.message }

func (e *localizedSetupError) Unwrap() error { return e.cause }

func setupError(lang, key string, cause error) error {
	return &localizedSetupError{message: i18n.Translate(lang, key), cause: cause}
}

// SetupMode is the interface the setup wizard should be presented in.
type SetupMode int

const (
	// SetupModeTUI runs the terminal wizard.
	SetupModeTUI SetupMode = iota
	// SetupModeGUI runs the native graphical wizard.
	SetupModeGUI
	// SetupModeInline runs the prompt-based wizard without terminal controls.
	SetupModeInline
	// SetupModeError means interactive setup is impossible.
	SetupModeError
)

// selectSetupMode picks the wizard presentation, per AI.md PART 32
// "Detection priority for setup wizard". Remote sessions always use the TUI —
// X11 forwarding is slow and Mosh has none at all — a local display gets the
// GUI, a plain terminal gets the TUI, and anything else is an error.
func selectSetupMode(override string) (SetupMode, error) {
	return selectSetupModeFor(override, display.DetectDisplayEnv(), gui.IsGUIAvailable())
}

func selectSetupModeFor(override string, env display.DisplayEnv, guiAvailable bool) (SetupMode, error) {
	switch override {
	case "gui":
		if !guiAvailable {
			return SetupModeError, errGUIUnavailable
		}
		return SetupModeGUI, nil
	case "tui":
		if !env.IsTerminal || env.IsDumbTerminal() {
			return SetupModeError, errNoInteractiveSetup
		}
		if env.Cols > 0 && env.Cols < 40 {
			return SetupModeInline, nil
		}
		return SetupModeTUI, nil
	}
	if env.IsTerminal && env.IsDumbTerminal() {
		return SetupModeInline, nil
	}

	if env.IsSSH || env.IsMosh {
		if env.IsTerminal {
			if env.Cols > 0 && env.Cols < 40 {
				return SetupModeInline, nil
			}
			return SetupModeTUI, nil
		}
		return SetupModeError, errNoInteractiveSetup
	}
	if env.HasDisplay && guiAvailable {
		return SetupModeGUI, nil
	}
	if env.IsTerminal {
		if env.Cols > 0 && env.Cols < 40 {
			return SetupModeInline, nil
		}
		return SetupModeTUI, nil
	}
	return SetupModeError, errNoInteractiveSetup
}

// wizardLang resolves the wizard's locale from the environment using the
// AI.md PART 30 priority chain (LC_ALL, then LANG, then English).
func wizardLang() string {
	for _, key := range []string{"LC_ALL", "LANG"} {
		v := os.Getenv(key)
		if v == "" {
			continue
		}
		code := strings.ToLower(strings.Split(strings.Split(v, ".")[0], "_")[0])
		if i18n.IsSupported(code) {
			return code
		}
	}
	return "en"
}

// focusIndex identifies the focused control in the wizard form.
type focusIndex int

const (
	focusServer focusIndex = iota
	focusToken
	focusSave
	focusDefault
	focusTest
	focusCount
)

// testResultMsg carries the outcome of a connection test.
type testResultMsg struct {
	err        error
	serverName string
	version    string
}

// textField is a minimal single-line text input. bubbles/textinput is not
// used here because its clipboard dependency has no go.sum entry in this
// module and adding one is out of scope for the wizard.
type textField struct {
	value       string
	placeholder string
	focused     bool
	masked      bool
	charLimit   int
}

// focus marks the field as receiving keystrokes.
func (f *textField) focus() {
	f.focused = true
}

// blur stops the field from receiving keystrokes.
func (f *textField) blur() {
	f.focused = false
}

// Value returns the text entered so far.
func (f textField) Value() string {
	return f.value
}

// insert appends text, respecting the character limit.
func (f *textField) insert(s string) {
	if f.charLimit > 0 && len([]rune(f.value))+len([]rune(s)) > f.charLimit {
		return
	}
	f.value += s
}

// handleKey applies one keystroke to the field.
func (f *textField) handleKey(msg tea.KeyPressMsg) {
	switch msg.Code {
	case tea.KeyBackspace:
		if r := []rune(f.value); len(r) > 0 {
			f.value = string(r[:len(r)-1])
		}
	default:
		if msg.Text != "" {
			f.insert(msg.Text)
		}
	}
}

// View renders the field contents, masking a secret and showing a cursor while the field is focused.
func (f textField) View() string {
	text := f.value
	if f.masked {
		text = strings.Repeat("*", len([]rune(f.value)))
	}
	if text == "" && !f.focused {
		return f.placeholder
	}
	if f.focused {
		text += "_"
	}
	return text
}

// setupModel is the bubbletea model backing the TUI setup wizard.
type setupModel struct {
	lang          string
	inputs        []textField
	focus         focusIndex
	saveToCfg     bool
	setDefault    bool
	testing       bool
	tested        bool
	testErr       string
	serverMsg     string
	validErr      string
	cancelled     bool
	confirmed     bool
	width         int
	palette       theme.TerminalPalette
	errorSymbol   string
	successSymbol string
}

// newSetupModel builds the wizard form with the server URL and token inputs.
func newSetupModel(lang string, palette theme.TerminalPalette) setupModel {
	return newSetupModelWithUnicode(lang, palette, ConfiguredTUIUnicode())
}

func newSetupModelWithUnicode(lang string, palette theme.TerminalPalette, unicodeEnabled bool) setupModel {
	env := display.DetectDisplayEnv()
	env.UnicodeEnabled = unicodeEnabled
	errorSymbol, successSymbol := "[ERR]", "[OK]"
	if env.SupportsUnicode() {
		errorSymbol, successSymbol = "✗", "✓"
	}
	server := textField{placeholder: "https://", charLimit: 512, focused: true}
	token := textField{
		placeholder: i18n.Translate(lang, "setup.token_placeholder"),
		charLimit:   512,
		masked:      true,
	}

	return setupModel{
		lang:          lang,
		inputs:        []textField{server, token},
		saveToCfg:     true,
		width:         72,
		palette:       palette,
		errorSymbol:   errorSymbol,
		successSymbol: successSymbol,
	}
}

// Init has no startup work; the wizard renders its own cursor.
func (m setupModel) Init() tea.Cmd {
	return nil
}

// serverURL returns the trimmed server URL entered by the user, defaulting to
// an https:// scheme when the user typed a bare host.
func (m setupModel) serverURL() string {
	v := strings.TrimSpace(m.inputs[focusServer].Value())
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
		v = "https://" + v
	}
	return strings.TrimSuffix(v, "/")
}

// token returns the trimmed API token entered by the user.
func (m setupModel) token() string {
	return strings.TrimSpace(m.inputs[focusToken].Value())
}

// focusInput moves keyboard focus to the given control.
func (m *setupModel) focusInput(idx focusIndex) tea.Cmd {
	m.focus = idx
	for i := range m.inputs {
		if focusIndex(i) == idx {
			m.inputs[i].focus()
			continue
		}
		m.inputs[i].blur()
	}
	return nil
}

// testConnection returns a command that validates the server URL format and
// probes the server's health endpoint, per AI.md PART 32 "CONNECTION TEST".
func testConnection(url, token, lang string) tea.Cmd {
	return func() tea.Msg {
		apiClient := api.NewAPIClient(url, "", commonversion.UserAgent(), lang)
		apiClient.SetTimeout(10 * time.Second)
		discovery, err := apiClient.Autodiscover(context.Background())
		if err != nil {
			if api.IsUnauthorized(err) {
				return testResultMsg{err: setupError(lang, "errors.unauthorized", err)}
			}
			return testResultMsg{err: setupError(lang, "errors.server_error", err)}
		}
		if discovery.Name != "ipgaze" {
			return testResultMsg{err: setupError(lang, "errors.server_error", nil)}
		}

		apiVersion := discovery.APIVersion
		req, err := http.NewRequest(http.MethodGet, url+api.VersionedAPIPath(apiVersion, "server/healthz"), nil)
		if err != nil {
			return testResultMsg{err: setupError(lang, "errors.server_error", err)}
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", commonversion.UserAgent())
		req.Header.Set("Accept-Language", lang)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := httpretry.Do(context.Background(), client, req, 3, time.Second, true)
		if err != nil {
			return testResultMsg{err: setupError(lang, "errors.server_error", err)}
		}
		//nolint:errcheck
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			key := "errors.unauthorized"
			if resp.StatusCode == http.StatusForbidden {
				key = "errors.forbidden"
			}
			return testResultMsg{err: setupError(lang, key, nil)}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return testResultMsg{err: setupError(lang, "errors.server_error", nil)}
		}

		if token != "" {
			checkReq, reqErr := http.NewRequest(http.MethodGet, url+api.VersionedAPIPath(apiVersion, "server/auth/check"), nil)
			if reqErr != nil {
				return testResultMsg{err: setupError(lang, "errors.server_error", reqErr)}
			}
			checkReq.Header.Set("Authorization", "Bearer "+token)
			checkReq.Header.Set("User-Agent", commonversion.UserAgent())
			checkReq.Header.Set("Accept-Language", lang)
			checkResp, checkErr := httpretry.Do(context.Background(), client, checkReq, 3, time.Second, true)
			if checkErr != nil {
				return testResultMsg{err: setupError(lang, "errors.server_error", checkErr)}
			}
			_ = checkResp.Body.Close()
			if checkResp.StatusCode != http.StatusOK {
				return testResultMsg{err: setupError(lang, "errors.token_invalid", nil)}
			}
		}
		return testResultMsg{serverName: discovery.Name, version: discovery.Version}
	}
}

// Update handles keyboard navigation, form editing, and connection results.
func (m setupModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}

	case testResultMsg:
		m.testing = false
		m.tested = true
		if msg.err != nil {
			m.testErr = LocalizedErrorMessage(m.lang, msg.err)
			m.serverMsg = ""
			return m, nil
		}
		m.testErr = ""
		m.serverMsg = i18n.TranslateFormat(m.lang, "setup.connected",
			"server", msg.serverName, "version", displayVersion(msg.version))
		m.confirmed = true
		return m, tea.Quit

	case tea.KeyPressMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			return m, tea.Quit

		case "tab", "down":
			return m, m.focusInput((m.focus + 1) % focusCount)

		case "shift+tab", "up":
			return m, m.focusInput((m.focus + focusCount - 1) % focusCount)

		case "space":
			if m.focus == focusSave {
				m.saveToCfg = !m.saveToCfg
				return m, nil
			}
			if m.focus == focusDefault {
				m.setDefault = !m.setDefault
				return m, nil
			}

		case "enter":
			if m.focus == focusSave {
				m.saveToCfg = !m.saveToCfg
				return m, nil
			}
			if m.focus == focusDefault {
				m.setDefault = !m.setDefault
				return m, nil
			}
			url := m.serverURL()
			if !ValidateServerURL(url) {
				m.validErr = i18n.Translate(m.lang, "setup.invalid_url")
				return m, m.focusInput(focusServer)
			}
			m.validErr = ""
			m.testErr = ""
			m.testing = true
			return m, testConnection(url, m.token(), m.lang)
		}
	}

	key, ok := msg.(tea.KeyPressMsg)
	if ok && (m.focus == focusServer || m.focus == focusToken) {
		m.inputs[m.focus].handleKey(key)
	}
	return m, nil
}

// displayVersion returns the server version or a placeholder when unknown.
func displayVersion(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

func (m setupModel) ansiColor(light, dark string) color.Color {
	isDark := m.palette.Foreground == theme.TerminalPaletteDark.Foreground
	return lipgloss.LightDark(isDark)(lipgloss.Color(light), lipgloss.Color(dark))
}

// View renders the wizard screen drawn in AI.md PART 32
// "TUI Setup Wizard (Terminal - Bubbletea)".
func (m setupModel) View() tea.View {
	title := lipgloss.NewStyle().
		Bold(true).
		Foreground(m.ansiColor(theme.TerminalPaletteLight.Primary, theme.TerminalPaletteDark.Primary))
	label := lipgloss.NewStyle().Foreground(m.ansiColor(theme.TerminalPaletteLight.Foreground, theme.TerminalPaletteDark.Foreground))
	muted := lipgloss.NewStyle().Foreground(m.ansiColor(theme.TerminalPaletteLight.Muted, theme.TerminalPaletteDark.Muted))
	errStyle := lipgloss.NewStyle().Foreground(m.ansiColor(theme.TerminalPaletteLight.Error, theme.TerminalPaletteDark.Error))
	okStyle := lipgloss.NewStyle().Foreground(m.ansiColor(theme.TerminalPaletteLight.Success, theme.TerminalPaletteDark.Success))

	var sb strings.Builder
	sb.WriteString(title.Render(i18n.TranslateFormat(m.lang, "setup.title", "app", appDisplayName)) + "\n\n")
	sb.WriteString(label.Render(i18n.Translate(m.lang, "setup.intro")) + "\n\n")

	sb.WriteString(label.Render(i18n.Translate(m.lang, "setup.server_url_label")+":") + "\n")
	sb.WriteString(m.renderField(focusServer) + "\n\n")

	sb.WriteString(label.Render(i18n.Translate(m.lang, "setup.token_label")+":") + "\n")
	sb.WriteString(m.renderField(focusToken) + "\n\n")

	check := "[ ]"
	if m.saveToCfg {
		check = "[x]"
	}
	saveLine := check + " " + i18n.Translate(m.lang, "setup.save_option")
	sb.WriteString(m.renderControl(focusSave, saveLine) + "\n\n")
	check = "[ ]"
	if m.setDefault {
		check = "[x]"
	}
	defaultLine := check + " " + i18n.Translate(m.lang, "setup.default_option")
	sb.WriteString(m.renderControl(focusDefault, defaultLine) + "\n\n")

	sb.WriteString(m.renderControl(focusTest, "["+i18n.Translate(m.lang, "setup.test_connection")+"]") + "\n\n")

	switch {
	case m.testing:
		sb.WriteString(muted.Render(i18n.TranslateFormat(m.lang, "setup.testing", "server", m.serverURL())) + "\n")
	case m.validErr != "":
		sb.WriteString(errStyle.Render(m.errorSymbol+" "+m.validErr) + "\n")
	case m.testErr != "":
		sb.WriteString(errStyle.Render(m.errorSymbol+" "+i18n.TranslateFormat(m.lang, "setup.failed", "error", m.testErr)) + "\n")
	case m.serverMsg != "":
		sb.WriteString(okStyle.Render(m.successSymbol+" "+m.serverMsg) + "\n")
	default:
		sb.WriteString("\n")
	}

	sb.WriteString("\n" + muted.Render(i18n.Translate(m.lang, "setup.hint")) + "\n")

	box := lipgloss.NewStyle().
		Border(lipgloss.DoubleBorder()).
		BorderForeground(m.ansiColor(theme.TerminalPaletteLight.Border, theme.TerminalPaletteDark.Border)).
		Padding(1, 2)
	return tea.NewView(box.Render(strings.TrimRight(sb.String(), "\n")) + "\n")
}

// renderField renders one text input with a focus marker.
func (m setupModel) renderField(idx focusIndex) string {
	marker := "  "
	if m.focus == idx {
		marker = "> "
	}
	return marker + "[" + m.inputs[idx].View() + "]"
}

// renderControl renders a non-text control (checkbox, button) with a marker.
func (m setupModel) renderControl(idx focusIndex, text string) string {
	marker := "  "
	if m.focus == idx {
		marker = "> "
	}
	return marker + text
}

// appDisplayName is the application name shown in the wizard header.
const appDisplayName = "IPGaze"

// ConfiguredTUITheme returns the raw `tui.theme` value from cli.yml, or an
// empty string when the file is missing or the key is unset (AI.md PART 32
// "Theme is set in cli.yml"). The raw field is read rather than the
// tuiTheme() accessor because the accessor substitutes DefaultTUITheme,
// which would suppress COLORFGBG autodetection for an unset key.
func ConfiguredTUITheme() string {
	cfg, err := loadCLIConfigFromFile()
	if err != nil || cfg == nil {
		return ""
	}
	return cfg.TUI.Theme
}

// ConfiguredTUIUnicode reports whether cli.yml permits Unicode TUI symbols.
// Unicode is enabled by default and falls back to ASCII when explicitly false.
func ConfiguredTUIUnicode() bool {
	cfg, err := loadCLIConfigFromFile()
	return err != nil || cfg == nil || cfg.tuiUnicode()
}

// wizardPalette returns the ANSI palette for the wizard, honouring the
// configured TUI theme and falling back to COLORFGBG autodetection.
func wizardPalette() theme.TerminalPalette {
	return theme.TerminalPaletteFor(terminal.DetectThemeName(ConfiguredTUITheme()))
}

// RunSetupWizard launches the interactive wizard and persists the result.
// It returns nil immediately when a server is already configured.
func RunSetupWizard() error {
	cfg, err := loadCLIConfigFromFile()
	if err != nil {
		cfg = nil
	}
	return RunSetupWizardFor(cfg, paths.ConfigFile(), wizardLang())
}

// RunSetupWizardFor runs setup using the resolved profile and language.
func RunSetupWizardFor(cfg *CLIConfig, configPath, lang string) error {
	if cfg != nil && cfg.Server.Primary != "" {
		return nil
	}
	if cfg == nil {
		cfg = &CLIConfig{}
	}

	mode, modeErr := selectSetupMode(cfg.Display.Mode)
	if modeErr != nil {
		return modeErr
	}
	if mode == SetupModeError {
		return errNoInteractiveSetup
	}
	if mode == SetupModeInline {
		return runInlineSetupWizardFor(cfg, configPath, lang, os.Stdin, os.Stdout, func() ([]byte, error) {
			return term.ReadPassword(int(os.Stdin.Fd()))
		})
	}
	if mode == SetupModeGUI {
		server, token, saveConfig, setDefault, confirmed, guiErr := gui.LaunchSetupWizard(lang, "auto", cfg.Server.Primary)
		if guiErr != nil {
			return guiErr
		}
		if !confirmed {
			return ErrSetupCancelled
		}
		if err := applyWizardResult(cfg, configPath, paths.ConfigFile(), server, token, saveConfig, setDefault); err != nil {
			return err
		}
		if saveConfig {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "setup.saved", "path", configPath))
		}
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errNoInteractiveSetup
	}

	p := tea.NewProgram(newSetupModelWithUnicode(lang, wizardPalette(), cfg.tuiUnicode()))
	result, err := p.Run()
	if err != nil {
		return err
	}

	model, ok := result.(setupModel)
	if !ok || model.cancelled || !model.confirmed {
		return ErrSetupCancelled
	}

	if err := applyWizardResult(cfg, configPath, paths.ConfigFile(), model.serverURL(), model.token(), model.saveToCfg, model.setDefault); err != nil {
		return err
	}
	if model.saveToCfg {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "setup.saved", "path", configPath))
	}
	return nil
}

func applyWizardResult(cfg *CLIConfig, configPath, defaultPath, server, token string, saveConfig, setDefault bool) error {
	cfg.Server.Primary = server
	cfg.Auth.Token = token
	if !saveConfig {
		return nil
	}

	active := *cfg
	entries := []configWrite{{path: configPath, cfg: &active}}
	activeAbs, activeErr := filepath.Abs(configPath)
	defaultAbs, defaultErr := filepath.Abs(defaultPath)
	if activeErr != nil {
		return fmt.Errorf("resolve active CLI config path: %w", activeErr)
	}
	if defaultErr != nil {
		return fmt.Errorf("resolve default CLI config path: %w", defaultErr)
	}
	if setDefault && filepath.Clean(activeAbs) != filepath.Clean(defaultAbs) {
		defaultConfig, err := LoadCLIConfigFrom(defaultPath)
		if err != nil {
			return fmt.Errorf("load default CLI config: %w", err)
		}
		defaultConfig.Server.Primary = server
		defaultConfig.Auth.Token = token
		entries = append(entries, configWrite{path: defaultPath, cfg: defaultConfig})
	}
	return saveCLIConfigSet(entries)
}

type configWrite struct {
	path string
	cfg  *CLIConfig
}

type configSnapshot struct {
	path    string
	content []byte
	mode    os.FileMode
	existed bool
}

func saveCLIConfigSet(entries []configWrite) error {
	return saveCLIConfigSetWith(entries, SaveCLIConfigToFile)
}

func saveCLIConfigSetWith(entries []configWrite, save func(*CLIConfig, string) error) error {
	snapshots := make([]configSnapshot, 0, len(entries))
	for _, entry := range entries {
		content, err := os.ReadFile(entry.path)
		snapshot := configSnapshot{path: entry.path, content: content, mode: 0o600}
		if err == nil {
			info, statErr := os.Stat(entry.path)
			if statErr != nil {
				return statErr
			}
			snapshot.existed = true
			snapshot.mode = info.Mode().Perm()
		} else if !os.IsNotExist(err) {
			return err
		}
		snapshots = append(snapshots, snapshot)
	}
	written := 0
	for _, entry := range entries {
		if err := save(entry.cfg, entry.path); err != nil {
			var rollbackErr error
			rollbackThrough := written
			var readOnlyErr *configPathReadOnlyError
			if errors.As(err, &readOnlyErr) {
				rollbackThrough--
			}
			for i := rollbackThrough; i >= 0; i-- {
				snapshot := snapshots[i]
				if snapshot.existed {
					rollbackErr = errors.Join(rollbackErr, restoreConfigSnapshot(snapshot))
				} else if removeErr := os.Remove(snapshot.path); removeErr != nil && !os.IsNotExist(removeErr) {
					rollbackErr = errors.Join(rollbackErr, removeErr)
				}
			}
			return errors.Join(fmt.Errorf("save CLI config %s: %w", entry.path, err), rollbackErr)
		}
		written++
	}
	return nil
}

func restoreConfigSnapshot(snapshot configSnapshot) error {
	file, err := os.CreateTemp(filepath.Dir(snapshot.path), ".ipgaze-cli-config-restore-*")
	if err != nil {
		return fmt.Errorf("create config rollback file: %w", err)
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(snapshot.mode); err != nil {
		_ = file.Close()
		return fmt.Errorf("restore config permissions: %w", err)
	}
	if _, err := file.Write(snapshot.content); err != nil {
		_ = file.Close()
		return fmt.Errorf("restore config contents: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync config rollback: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close config rollback: %w", err)
	}
	if err := os.Rename(tempPath, snapshot.path); err != nil {
		return fmt.Errorf("restore config file: %w", err)
	}
	return nil
}

func runInlineSetupWizardFor(cfg *CLIConfig, configPath, lang string, input io.Reader, output io.Writer, readSecret func() ([]byte, error)) error {
	if !canRunInlineWizard(input == os.Stdin && term.IsTerminal(int(os.Stdin.Fd())), output == os.Stdout && term.IsTerminal(int(os.Stdout.Fd()))) {
		return errNoInteractiveSetup
	}
	reader := bufio.NewReader(input)
	for {
		server, err := promptLine(reader, output, i18n.Translate(lang, "setup.inline_server_prompt"))
		if err != nil {
			return err
		}
		server = normalizeWizardServerURL(server)
		if !ValidateServerURL(server) {
			fmt.Fprintln(output, i18n.Translate(lang, "setup.invalid_url"))
			continue
		}
		fmt.Fprint(output, i18n.Translate(lang, "setup.inline_token_prompt"))
		tokenBytes, err := readSecret()
		if err != nil {
			return err
		}
		fmt.Fprintln(output)
		token := strings.TrimSpace(string(tokenBytes))
		saveConfig, err := promptYesNo(reader, output, i18n.Translate(lang, "setup.inline_save_prompt"), true, lang)
		if err != nil {
			return err
		}
		setDefault, err := promptYesNo(reader, output, i18n.Translate(lang, "setup.inline_default_prompt"), false, lang)
		if err != nil {
			return err
		}
		fmt.Fprintln(output, i18n.Translate(lang, "setup.inline_testing"))
		result, ok := testConnection(server, token, lang)().(testResultMsg)
		if !ok {
			return errors.New(i18n.Translate(lang, "errors.server_error"))
		}
		if result.err != nil {
			fmt.Fprintln(output, i18n.TranslateFormat(lang, "setup.failed", "error", LocalizedErrorMessage(lang, result.err)))
			retry, retryErr := promptYesNo(reader, output, i18n.Translate(lang, "setup.inline_retry_prompt"), true, lang)
			if retryErr != nil {
				return retryErr
			}
			if retry {
				continue
			}
			return result.err
		}
		cfg.Server.Primary = server
		cfg.Auth.Token = token
		if err := applyWizardResult(cfg, configPath, paths.ConfigFile(), server, token, saveConfig, setDefault); err != nil {
			return err
		}
		if saveConfig {
			fmt.Fprintln(output, i18n.TranslateFormat(lang, "setup.saved", "path", configPath))
		}
		return nil
	}
}

func normalizeWizardServerURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	return strings.TrimSuffix(value, "/")
}

func canRunInlineWizard(stdinTerminal, stdoutTerminal bool) bool {
	return stdinTerminal && stdoutTerminal
}

func promptLine(reader *bufio.Reader, output io.Writer, prompt string) (string, error) {
	if _, err := fmt.Fprint(output, prompt); err != nil {
		return "", err
	}
	line, err := reader.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func promptYesNo(reader *bufio.Reader, output io.Writer, prompt string, defaultValue bool, lang string) (bool, error) {
	for {
		answer, err := promptLine(reader, output, prompt)
		if err != nil {
			return false, err
		}
		if answer == "" {
			return defaultValue, nil
		}
		value, parseErr := config.ParseBool(answer, defaultValue)
		if parseErr == nil {
			return value, nil
		}
		fmt.Fprintln(output, i18n.Translate(lang, "setup.inline_invalid_answer"))
	}
}

// EnsureConfigured runs the setup wizard when no server is configured yet.
// Called once at CLI startup, before the server URL is required.
func EnsureConfigured() error {
	cfg, _ := loadCLIConfigFromFile()
	if cfg == nil || cfg.Server.Primary == "" {
		return RunSetupWizard()
	}
	return nil
}
