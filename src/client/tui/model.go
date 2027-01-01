// Package tui provides the bubbletea-based terminal UI for the ipgaze CLI.
// The Model is the main interactive component; it displays IP lookup results
// and allows the user to navigate, search, and read per-field detail.
package tui

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/apimgr/ipgaze/src/client/api"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/terminal"
)

// IPData holds the resolved IP lookup fields shown in the TUI view.
type IPData struct {
	IP                 string
	Hostname           string
	Country            string
	CountryISO         string
	CountryEU          *bool
	City               string
	RegionName         string
	RegionCode         string
	ASN                string
	ASNOrg             string
	Latitude           float64
	Longitude          float64
	Timezone           string
	PostalCode         string
	IsVPN              *bool
	IsProxy            *bool
	IsTor              *bool
	IsTorHiddenService *bool
}

// state tracks what the TUI is currently showing.
type state int

const (
	stateMenu state = iota
	stateLoading
	stateResult
	stateError
	stateLookupInput
	stateLookupLoading
	statePortInput
	statePortLoading
	statePortResult
	statePortError
	stateOwnerTokens
	stateUpdateChecking
	stateUpdateResult
	stateUpdateConfirm
	stateUpdateInstalling
	stateUpdateError
	stateHelp
)

type menuAction string

const (
	menuLookup      menuAction = "lookup"
	menuPortCheck   menuAction = "port-check"
	menuOwnerTokens menuAction = "owner-tokens"
	menuUpdateCheck menuAction = "update-check"
)

var menuActions = []menuAction{menuLookup, menuPortCheck, menuOwnerTokens, menuUpdateCheck}

// Model is the bubbletea model for the ipgaze TUI.
type Model struct {
	spinner                spinner.Model
	state                  state
	data                   *IPData
	errMsg                 string
	menuCursor             int
	portInput              string
	portError              string
	lookupInput            string
	lookupError            string
	portResult             *PortCheckData
	portCheck              func(uint64) tea.Cmd
	lookupIP               func(string) tea.Cmd
	ownerTokenCommands     OwnerTokenCommands
	updateCheck            func() tea.Cmd
	updateInstall          func() tea.Cmd
	updateMessage          string
	updateError            string
	ownerTokenList         *api.OwnerTokenList
	ownerTokenCursor       int
	ownerTokenLoading      bool
	ownerTokenErr          string
	ownerTokenMessage      string
	ownerTokenSecret       string
	ownerTokenPrompt       string
	ownerTokenInput        string
	ownerTokenConfirm      string
	ownerTokenPendingID    string
	ownerTokenPendingName  string
	ownerTokenPendingScope string
	// lang is the resolved locale used for every user-facing string.
	lang       string
	binaryName string
	version    string
	serverURL  string
	// width and height are the current terminal dimensions.
	width  int
	height int
	// sizeMode classifies the terminal into a responsive tier.
	sizeMode terminal.SizeMode
	// layout holds the settings derived from sizeMode.
	layout LayoutConfig
	// viewportWidth and viewportHeight are the usable content dimensions
	// after reserving space for header, footer, and borders.
	viewportWidth  int
	viewportHeight int
	// cursor is the index of the selected row within the visible rows.
	cursor int
	// scrollOffset is the index of the first visible row.
	scrollOffset int
	// expanded shows the selected row's untruncated value when true.
	expanded bool
	// searching is true while the search input is accepting keystrokes.
	searching bool
	// searchQuery filters rows by label or value substring.
	searchQuery string
	// previousState is restored when the help screen is closed.
	previousState state
}

// IPResultMsg carries a resolved IPData from the API fetch command.
type IPResultMsg struct {
	Data *IPData
}

// IPErrorMsg carries an error from the API fetch command.
type IPErrorMsg struct {
	Err error
}

// PortCheckData contains the response fields needed by the TUI port view.
type PortCheckData struct {
	IP        string
	Port      uint64
	Reachable bool
}

// PortCheckResultMsg carries a successful server port check.
type PortCheckResultMsg struct {
	Data *PortCheckData
}

// PortCheckErrorMsg carries a failed server port check.
type PortCheckErrorMsg struct {
	Err error
}

// UpdateCheckResultMsg carries the localized result of a client update check.
type UpdateCheckResultMsg struct {
	Message string
	Err     error
}

// UpdateInstallResultMsg carries the localized result of an update install.
type UpdateInstallResultMsg struct {
	Message string
	Err     error
}

// newModel creates a new TUI Model in the main menu, using the detected
// terminal size for its initial responsive layout.
func newModel() Model {
	return newModelWithLang("en")
}

// newModelWithLang creates a Model that renders all text in the given locale.
func newModelWithLang(lang string) Model {
	return newModelWithIdentityHeaderAndLang("", "", "", lang)
}

// NewModelWithIdentityHeaderAndLang creates a TUI model with a localized identity header.
func NewModelWithIdentityHeaderAndLang(binaryName, version, serverURL, lang string) Model {
	return newModelWithIdentityHeaderAndLang(binaryName, version, serverURL, lang)
}

func newModelWithIdentityHeaderAndLang(binaryName, version, serverURL, lang string) Model {
	s := spinner.New()
	s.Spinner = spinner.Spinner{Frames: symbols.Spinner, FPS: spinner.Dot.FPS}
	s.Style = lipgloss.NewStyle().Foreground(lipgloss.Color(activePalette.Primary))

	size := terminal.GetTerminalSize()
	m := Model{
		spinner:    s,
		state:      stateMenu,
		lang:       lang,
		binaryName: binaryName,
		version:    version,
		serverURL:  serverURL,
		width:      size.Cols,
		height:     size.Rows,
		sizeMode:   size.Mode,
		layout:     GetLayoutConfig(size.Mode),
	}
	m.calculateLayout()
	return m
}

// SetPortCheckCommand wires the asynchronous server call used by the port-check view.
func (m *Model) SetPortCheckCommand(check func(uint64) tea.Cmd) {
	m.portCheck = check
}

// SetLookupCommand wires the asynchronous explicit-address lookup used by the lookup view.
func (m *Model) SetLookupCommand(lookup func(string) tea.Cmd) {
	m.lookupIP = lookup
}

// SetUpdateCheckCommand wires the asynchronous client update check.
func (m *Model) SetUpdateCheckCommand(check func() tea.Cmd) {
	m.updateCheck = check
}

// SetUpdateInstallCommand wires the confirmed asynchronous update installation.
func (m *Model) SetUpdateInstallCommand(install func() tea.Cmd) {
	m.updateInstall = install
}

// ViewInventory lists the server-facing commands represented in the main menu,
// in the same order as the CLI help examples.
func ViewInventory() []string {
	return []string{string(menuLookup), string(menuPortCheck), string(menuOwnerTokens), string(menuUpdateCheck), "update-install"}
}

// Init starts the spinner tick and any initial fetch commands.
func (m Model) Init() tea.Cmd {
	return m.spinner.Tick
}

// resize recomputes the size mode, layout, and viewport for new dimensions.
func (m *Model) resize(width, height int) {
	if width > 0 {
		m.width = width
	}
	if height > 0 {
		m.height = height
	}
	m.sizeMode = sizeModeFor(m.width, m.height)
	m.layout = GetLayoutConfig(m.sizeMode)
	m.calculateLayout()
	m.ensureVisible(m.cursor)
}

// calculateLayout reserves space for chrome and clamps the viewport to a
// minimum usable size, per AI.md PART 32 "Viewport Management".
func (m *Model) calculateLayout() {
	headerHeight := 0
	if m.hasStartupHeader() {
		headerHeight = m.startupHeaderHeight()
	} else if m.layout.ShowHeader {
		headerHeight = 1
	}
	footerHeight := 0
	if m.layout.ShowFooter {
		footerHeight = 1
	}
	borderHeight := 0
	if m.layout.ShowBorders {
		borderHeight = 2
	}

	m.viewportHeight = m.height - headerHeight - footerHeight - borderHeight
	m.viewportWidth = m.width

	if m.layout.ShowSidebar {
		m.viewportWidth = m.width - m.layout.SidebarWidth
	}

	if m.viewportHeight < 3 {
		m.viewportHeight = 3
	}
	if m.viewportWidth < 20 {
		m.viewportWidth = 20
	}
}

func (m Model) contentWidth() int {
	width := m.width
	if m.layout.ShowBorders {
		width -= 4
	}
	if width < 1 {
		return 1
	}
	return width
}

// ensureVisible scrolls so that index is inside the viewport.
func (m *Model) ensureVisible(index int) {
	if index < m.scrollOffset {
		m.scrollOffset = index
	}
	if index >= m.scrollOffset+m.viewportHeight {
		m.scrollOffset = index - m.viewportHeight + 1
	}
	if m.scrollOffset < 0 {
		m.scrollOffset = 0
	}
}

// visibleRows returns the rows matching the current search query.
func (m Model) visibleRows() []infoRow {
	if m.data == nil {
		return nil
	}
	rows := buildInfoRows(m.lang, m.layout, *m.data)
	if m.searchQuery == "" {
		return rows
	}
	q := strings.ToLower(m.searchQuery)
	filtered := make([]infoRow, 0, len(rows))
	for _, row := range rows {
		if strings.Contains(strings.ToLower(row.label), q) ||
			strings.Contains(strings.ToLower(row.value), q) {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

// clampCursor keeps the cursor inside the current row set.
func (m *Model) clampCursor() {
	n := len(m.visibleRows())
	if m.cursor >= n {
		m.cursor = n - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	m.ensureVisible(m.cursor)
}

// Update processes incoming messages and updates the model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		return m.handleKey(msg)

	case tea.WindowSizeMsg:
		m.resize(msg.Width, msg.Height)

	case spinner.TickMsg:
		if m.state == stateLoading || m.state == stateLookupLoading || m.state == statePortLoading || m.state == stateUpdateChecking || m.state == stateUpdateInstalling || (m.state == stateOwnerTokens && m.ownerTokenLoading) {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}

	case IPResultMsg:
		m.data = msg.Data
		if m.state == stateLoading || m.state == stateLookupLoading {
			m.state = stateResult
			m.lookupError = ""
			m.clampCursor()
		} else if m.state == stateHelp && (m.previousState == stateLoading || m.previousState == stateLookupLoading) {
			m.previousState = stateResult
		}

	case IPErrorMsg:
		m.errMsg = errorStatusMessage(msg.Err)
		if m.state == stateLoading || m.state == stateLookupLoading {
			m.state = stateError
		} else if m.state == stateHelp && (m.previousState == stateLoading || m.previousState == stateLookupLoading) {
			m.previousState = stateError
		}

	case PortCheckResultMsg:
		m.portResult = msg.Data
		m.portError = ""
		if m.state == statePortLoading {
			m.state = statePortResult
		} else if m.state == stateHelp && m.previousState == statePortLoading {
			m.previousState = statePortResult
		}

	case PortCheckErrorMsg:
		m.portError = errorStatusMessage(msg.Err)
		if m.state == statePortLoading {
			m.state = statePortError
		} else if m.state == stateHelp && m.previousState == statePortLoading {
			m.previousState = statePortError
		}

	case UpdateCheckResultMsg:
		if msg.Err != nil {
			m.updateError = errorStatusMessage(msg.Err)
			m.updateMessage = ""
			m.state = stateUpdateError
		} else {
			m.updateMessage = msg.Message
			m.updateError = ""
			m.state = stateUpdateResult
		}

	case UpdateInstallResultMsg:
		if msg.Err != nil {
			m.updateError = errorStatusMessage(msg.Err)
			m.updateMessage = ""
			m.state = stateUpdateError
		} else {
			m.updateError = ""
			m.updateMessage = msg.Message
			m.state = stateUpdateResult
		}

	case OwnerTokenListResultMsg:
		m.ownerTokenLoading = false
		m.ownerTokenList = msg.List
		if msg.Err != nil {
			m.ownerTokenErr = errorStatusMessage(msg.Err)
		} else {
			m.ownerTokenErr = ""
			m.ownerTokenMessage = ""
		}
		if m.ownerTokenList != nil && m.ownerTokenCursor >= len(m.ownerTokenList.Linked) {
			m.ownerTokenCursor = max(0, len(m.ownerTokenList.Linked)-1)
		}

	case OwnerTokenSecretResultMsg:
		m.ownerTokenLoading = false
		m.ownerTokenSecret = msg.Token
		if msg.Err != nil {
			m.ownerTokenErr = errorStatusMessage(msg.Err)
		} else {
			m.ownerTokenErr = ""
			m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_shown_once")
		}

	case OwnerTokenMutationResultMsg:
		m.ownerTokenLoading = false
		if msg.Err != nil {
			m.ownerTokenErr = errorStatusMessage(msg.Err)
		} else {
			m.ownerTokenErr = ""
			switch msg.Message {
			case "primary_revoked":
				m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_revoke_primary_success")
			case "linked_revoked":
				m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_status_revoked")
			case "linked_updated":
				m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_save")
			default:
				m.ownerTokenMessage = msg.Message
			}
			m.ownerTokenSecret = ""
			if m.ownerTokenCommands.Load != nil {
				return m, m.ownerTokenCommands.Load()
			}
		}
	}

	return m, nil
}

func errorStatusMessage(err error) string {
	if err == nil {
		return ""
	}
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		if message := apiErr.ResponseMessage(); message != "" {
			return message
		}
		return fmt.Sprintf("server error %d", apiErr.StatusCode)
	}
	return err.Error()
}

// handleKey implements the phone-friendly vim-style key map from
// AI.md PART 32 "Phone-Friendly Key Bindings".
func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	if m.searching {
		switch key {
		case "enter":
			m.searching = false
			m.clampCursor()
		case "esc":
			m.searching = false
			m.searchQuery = ""
			m.clampCursor()
		case "ctrl+c":
			return m, tea.Quit
		case "backspace":
			if r := []rune(m.searchQuery); len(r) > 0 {
				m.searchQuery = string(r[:len(r)-1])
			}
			m.clampCursor()
		default:
			if msg.Text != "" {
				m.searchQuery += msg.Text
				m.clampCursor()
			}
		}
		return m, nil
	}

	if m.state == stateMenu {
		switch key {
		case "up", "k":
			if m.menuCursor > 0 {
				m.menuCursor--
			}
			return m, nil
		case "down", "j":
			if m.menuCursor < len(menuActions)-1 {
				m.menuCursor++
			}
			return m, nil
		case "1":
			m.menuCursor = 0
			m.selectMenuAction()
			return m, nil
		case "2":
			m.menuCursor = 1
			m.selectMenuAction()
			return m, nil
		case "3":
			m.menuCursor = 2
			return m, m.selectMenuAction()
		case "4":
			m.menuCursor = 3
			return m, m.selectMenuAction()
		case "enter", "right", "l":
			return m, m.selectMenuAction()
		case "esc":
			return m, tea.Quit
		}
	}

	if m.state == stateOwnerTokens {
		return m, m.handleOwnerTokenKey(key, msg.Text)
	}

	if m.state == statePortInput {
		switch key {
		case "esc", "h":
			m.state = stateMenu
			m.portError = ""
			return m, nil
		case "enter":
			port, err := strconv.ParseUint(m.portInput, 10, 16)
			if err != nil || port == 0 || port > 65535 {
				m.portError = i18n.Translate(m.lang, "client.err_invalid_port")
				return m, nil
			}
			if m.portCheck == nil {
				m.state = statePortError
				m.portError = i18n.Translate(m.lang, "client.err_no_server")
				return m, nil
			}
			command := m.portCheck(port)
			if command == nil {
				m.state = statePortError
				m.portError = i18n.Translate(m.lang, "client.err_no_server")
				return m, nil
			}
			m.state = statePortLoading
			m.portError = ""
			return m, command
		case "backspace":
			if length := len(m.portInput); length > 0 {
				m.portInput = m.portInput[:length-1]
			}
			m.portError = ""
			return m, nil
		default:
			changed := false
			for _, r := range msg.Text {
				if r < '0' || r > '9' {
					continue
				}
				if len(m.portInput) >= 5 {
					m.portError = i18n.Translate(m.lang, "client.err_invalid_port")
					continue
				}
				m.portInput += string(r)
				changed = true
			}
			if changed {
				port, err := strconv.ParseUint(m.portInput, 10, 16)
				if err != nil || port == 0 || port > 65535 {
					m.portError = i18n.Translate(m.lang, "client.err_invalid_port")
				} else {
					m.portError = ""
				}
			}
			if msg.Text != "" {
				return m, nil
			}
		}
	}

	if m.state == stateLookupInput {
		switch key {
		case "esc", "h":
			m.state = stateResult
			m.lookupError = ""
			return m, nil
		case "enter":
			address := strings.TrimSpace(m.lookupInput)
			if net.ParseIP(address) == nil {
				m.lookupError = i18n.Translate(m.lang, "tui.invalid_ip")
				return m, nil
			}
			if m.lookupIP == nil {
				m.lookupError = i18n.Translate(m.lang, "client.err_no_server")
				return m, nil
			}
			command := m.lookupIP(address)
			if command == nil {
				m.lookupError = i18n.Translate(m.lang, "client.err_no_server")
				return m, nil
			}
			m.state = stateLookupLoading
			m.lookupError = ""
			return m, command
		case "backspace":
			if length := len(m.lookupInput); length > 0 {
				m.lookupInput = m.lookupInput[:length-1]
			}
			m.lookupError = ""
			return m, nil
		default:
			if msg.Text != "" {
				m.lookupInput += msg.Text
				m.lookupError = ""
			}
			return m, nil
		}
	}

	if m.state == statePortResult || m.state == statePortError {
		if key == "esc" || key == "h" {
			m.state = stateMenu
			m.portError = ""
			return m, nil
		}
		if key == "enter" || key == "r" {
			m.state = statePortInput
			m.portError = ""
			return m, nil
		}
	}
	if m.state == stateUpdateConfirm {
		switch key {
		case "y", "Y":
			if m.updateInstall == nil {
				m.updateError = i18n.Translate(m.lang, "client.err_no_server")
				m.state = stateUpdateError
				return m, nil
			}
			m.state = stateUpdateInstalling
			return m, m.updateInstall()
		case "n", "N", "esc", "h":
			m.state = stateUpdateResult
			return m, nil
		}
		return m, nil
	}
	if m.state == stateUpdateResult {
		if key == "i" {
			m.state = stateUpdateConfirm
			return m, nil
		}
		if key == "esc" || key == "h" || key == "enter" {
			m.state = stateMenu
			m.updateError = ""
			return m, nil
		}
	}
	if m.state == stateUpdateError {
		if key == "esc" || key == "h" || key == "enter" {
			m.state = stateMenu
			m.updateError = ""
			return m, nil
		}
	}

	switch key {
	case "q", "Q", "ctrl+c":
		return m, tea.Quit

	case "esc", "h":
		switch {
		case m.state == stateHelp:
			m.state = m.previousState
		case m.state == stateError:
			m.state = stateMenu
		case m.expanded:
			m.expanded = false
		case m.searchQuery != "":
			m.searchQuery = ""
			m.clampCursor()
		case m.state == stateResult:
			m.state = stateMenu
		case key == "esc":
			return m, tea.Quit
		}

	case "?":
		if m.state == stateHelp {
			m.state = m.previousState
		} else {
			m.previousState = m.state
			m.state = stateHelp
		}

	case "/":
		if m.state == stateResult {
			m.searching = true
			m.searchQuery = ""
		}

	case "a":
		if m.state == stateResult {
			m.lookupInput = ""
			m.lookupError = ""
			m.state = stateLookupInput
		}

	case "j", "down":
		if m.state == stateResult {
			m.cursor++
			m.clampCursor()
		}

	case "k", "up":
		if m.state == stateResult {
			m.cursor--
			m.clampCursor()
		}

	case "g", "home":
		m.cursor = 0
		m.ensureVisible(m.cursor)

	case "G", "end":
		m.cursor = len(m.visibleRows()) - 1
		m.clampCursor()

	case "l", "right", "enter":
		if m.state == stateResult {
			m.expanded = true
		}
	}

	return m, nil
}

func (m *Model) selectMenuAction() tea.Cmd {
	if m.menuCursor < 0 || m.menuCursor >= len(menuActions) {
		return nil
	}
	switch menuActions[m.menuCursor] {
	case menuLookup:
		if m.data != nil {
			m.state = stateResult
			m.clampCursor()
		} else if m.errMsg != "" {
			m.state = stateError
		} else {
			m.state = stateLoading
		}
	case menuPortCheck:
		m.portInput = ""
		m.portError = ""
		m.portResult = nil
		m.state = statePortInput
	case menuOwnerTokens:
		m.state = stateOwnerTokens
		return m.loadOwnerTokens()
	case menuUpdateCheck:
		m.updateMessage = ""
		m.updateError = ""
		if m.updateCheck == nil {
			m.state = stateUpdateError
			m.updateError = i18n.Translate(m.lang, "client.err_no_server")
			return nil
		}
		m.state = stateUpdateChecking
		return m.updateCheck()
	}
	return nil
}

// renderHelpHint returns the size-aware footer hint from AI.md PART 32.
func (m Model) renderHelpHint() string {
	switch m.sizeMode {
	case terminal.SizeModeMicro, terminal.SizeModeMinimal:
		return i18n.Translate(m.lang, "tui.hint_minimal")
	case terminal.SizeModeCompact:
		return i18n.Translate(m.lang, "tui.hint_compact")
	default:
		return i18n.Translate(m.lang, "tui.hint_full")
	}
}

// renderFooter renders the search prompt while searching, otherwise the hint.
func (m Model) renderFooter() string {
	if m.searching {
		return renderMuted(i18n.TranslateFormat(m.lang, "tui.search_prompt", "query", m.searchQuery))
	}
	if m.searchQuery != "" {
		return renderMuted(i18n.TranslateFormat(m.lang, "tui.search_active", "query", m.searchQuery) +
			"  " + m.renderHelpHint())
	}
	return renderMuted(m.renderHelpHint())
}

// renderHelpScreen lists every key binding, translated.
func (m Model) renderHelpScreen() string {
	bindings := []struct {
		keys string
		key  string
	}{
		{"j / k / ↓ / ↑", "tui.help_navigate"},
		{"g / G", "tui.help_jump"},
		{"l / enter", "tui.help_expand"},
		{"h / esc", "tui.help_back"},
		{"a", "tui.help_lookup"},
		{"/", "tui.help_search"},
		{"?", "tui.help_help"},
		{"q / ctrl+c", "tui.help_quit"},
	}

	var sb strings.Builder
	if m.layout.ShowHeader {
		sb.WriteString(titleStyle.Render(i18n.Translate(m.lang, "tui.help_title")) + "\n\n")
	}
	for _, b := range bindings {
		label := labelStyle.Render(b.keys)
		sb.WriteString("  " + label + " " +
			valueStyle.Render(truncate(i18n.Translate(m.lang, b.key), m.layout.TruncateAt)) + "\n")
	}
	return sb.String()
}

// renderRows renders the scrolled, filtered row list with the cursor.
func (m Model) renderRows() string {
	rows := m.visibleRows()
	if len(rows) == 0 {
		return renderMuted(i18n.TranslateFormat(m.lang, "tui.search_no_match", "query", m.searchQuery)) + "\n"
	}

	end := m.scrollOffset + m.viewportHeight
	if !m.layout.VerticalScroll || end > len(rows) {
		end = len(rows)
	}
	start := m.scrollOffset
	if start > end {
		start = end
	}

	var sb strings.Builder
	rowWidth := m.contentWidth()
	for i := start; i < end; i++ {
		selected := i == m.cursor
		sb.WriteString(renderInfoRowWidth(rows[i], m.layout, selected, rowWidth))
		sb.WriteString("\n")
		if selected && m.expanded {
			expandedWidth := rowWidth - 4
			if expandedWidth < 0 {
				expandedWidth = 0
			}
			value := rows[i].value
			if expandedWidth == 0 {
				value = ""
			} else {
				value = truncateDisplay(value, expandedWidth)
			}
			sb.WriteString("    " + valueStyle.Render(value) + "\n")
		}
	}
	return sb.String()
}

func (m Model) renderMenu() string {
	var sb strings.Builder
	if m.layout.ShowHeader {
		title := i18n.Translate(m.lang, "client.options_header")
		if m.binaryName != "" {
			title = m.binaryName
		}
		sb.WriteString(titleStyle.Render(title) + "\n\n")
	}
	sb.WriteString(renderMuted(truncateDisplay(i18n.Translate(m.lang, "client.description"), m.contentWidth())) + "\n\n")
	labels := []string{
		i18n.Translate(m.lang, "client.example_own_ip"),
		i18n.Translate(m.lang, "client.example_port_check"),
		i18n.Translate(m.lang, "preferences.tokens_title"),
		i18n.Translate(m.lang, "client.example_update_check"),
	}
	for index, label := range labels {
		labelWidth := m.contentWidth() - 2
		if labelWidth < 1 {
			labelWidth = 1
		}
		marker := "  "
		if index == m.menuCursor {
			marker = "> "
			label = selectedStyle.Render(label)
		}
		sb.WriteString(marker + truncateDisplay(label, labelWidth) + "\n")
	}
	return sb.String()
}

func (m Model) renderPortInput() string {
	var sb strings.Builder
	if m.layout.ShowHeader {
		sb.WriteString(titleStyle.Render(i18n.Translate(m.lang, "client.example_port_check")) + "\n\n")
	}
	input := m.portInput
	if input == "" {
		input = "_"
	}
	sb.WriteString(labelStyle.Render(i18n.Translate(m.lang, "client.port_number_label")) + " " +
		valueStyle.Render(input) + "\n")
	if m.portError != "" {
		sb.WriteString(renderError(truncateDisplay(m.portError, m.contentWidth())) + "\n")
	}
	return sb.String()
}

func (m Model) renderLookupInput() string {
	var sb strings.Builder
	if m.layout.ShowHeader {
		sb.WriteString(titleStyle.Render(i18n.Translate(m.lang, "tui.lookup_another_title")) + "\n\n")
	}
	input := m.lookupInput
	if input == "" {
		input = "_"
	}
	sb.WriteString(labelStyle.Render(i18n.Translate(m.lang, "client.port_ip_label")) + " " + valueStyle.Render(input) + "\n")
	if m.lookupError != "" {
		sb.WriteString(renderError(truncateDisplay(m.lookupError, m.contentWidth())) + "\n")
	}
	sb.WriteString("\n" + renderMuted(i18n.Translate(m.lang, "tui.lookup_submit_hint")) + "\n")
	return sb.String()
}

func (m Model) renderPortResult() string {
	if m.portResult == nil {
		return renderError(i18n.Translate(m.lang, "tui.no_data")) + "\n"
	}
	status := i18n.Translate(m.lang, "client.port_unreachable")
	statusView := renderError(status)
	if m.portResult.Reachable {
		status = i18n.Translate(m.lang, "client.port_reachable")
		statusView = renderSuccess(status)
	}
	var sb strings.Builder
	if m.layout.ShowHeader {
		sb.WriteString(titleStyle.Render(i18n.Translate(m.lang, "client.example_port_check")) + "\n\n")
	}
	sb.WriteString(labelStyle.Render(i18n.Translate(m.lang, "client.port_ip_label")) + " " +
		valueStyle.Render(truncateDisplay(m.portResult.IP, m.contentWidth())) + "\n")
	sb.WriteString(labelStyle.Render(i18n.Translate(m.lang, "client.port_number_label")) + " " +
		valueStyle.Render(strconv.FormatUint(m.portResult.Port, 10)) + "\n")
	sb.WriteString(labelStyle.Render(i18n.Translate(m.lang, "client.port_status_label")) + " " + statusView + "\n")
	return sb.String()
}

// View renders the current state of the TUI to a string.
func (m Model) View() tea.View {
	var content string
	switch m.state {
	case stateLoading:
		content = "\n  " + m.spinner.View() + " " +
			i18n.Translate(m.lang, "tui.loading") + "\n\n  " +
			m.renderHelpHint() + "\n"

	case stateError:
		content = "\n  " + renderError(truncate(m.errMsg, m.layout.TruncateAt)) +
			"\n\n  " + m.renderHelpHint() + "\n"

	case stateHelp:
		content = m.frame(m.renderHelpScreen())

	case stateMenu:
		content = m.frame(m.renderMenu())

	case statePortInput:
		content = m.frame(m.renderPortInput())

	case stateLookupInput:
		content = m.frame(m.renderLookupInput())

	case stateLookupLoading:
		content = m.frame("\n  " + m.spinner.View() + " " + i18n.Translate(m.lang, "tui.loading") + "\n")

	case statePortLoading:
		content = m.frame("\n  " + m.spinner.View() + " " + i18n.Translate(m.lang, "tui.port_checking") + "\n")

	case statePortResult:
		content = m.frame(m.renderPortResult())

	case statePortError:
		content = m.frame("\n  " + renderError(truncateDisplay(m.portError, m.contentWidth())) + "\n")

	case stateOwnerTokens:
		content = m.frame(m.renderOwnerTokens())

	case stateUpdateChecking:
		content = m.frame("\n  " + m.spinner.View() + " " + i18n.Translate(m.lang, "client.example_update_check") + "\n")

	case stateUpdateResult:
		content = "\n  " + truncateDisplay(m.updateMessage, m.contentWidth()) + "\n"
		content += "\n  [i] " + truncateDisplay(i18n.Translate(m.lang, "client.example_update_install"), m.contentWidth()) + "\n"
		content = m.frame(content + "\n  " + m.renderHelpHint() + "\n")

	case stateUpdateConfirm:
		content = m.frame("\n  " + truncateDisplay(m.updateMessage, m.contentWidth()) + "\n\n  " + i18n.Translate(m.lang, "client.update_prompt") + "\n")

	case stateUpdateInstalling:
		content = m.frame("\n  " + m.spinner.View() + " " + i18n.Translate(m.lang, "client.example_update_install") + "\n")

	case stateUpdateError:
		content = m.frame("\n  " + renderError(truncateDisplay(m.updateError, m.contentWidth())) + "\n\n  " + m.renderHelpHint() + "\n")

	case stateResult:
		if m.data == nil {
			content = renderError(i18n.Translate(m.lang, "tui.no_data")) + "\n"
			break
		}
		var sb strings.Builder
		if m.layout.ShowHeader && !m.hasStartupHeader() {
			sb.WriteString(titleStyle.Render(i18n.Translate(m.lang, "tui.title")) + "\n\n")
		}
		sb.WriteString(ipStyle.Render(truncateDisplay(m.data.IP, m.contentWidth())) + "\n\n")
		sb.WriteString(m.renderRows())
		sb.WriteString("\n" + renderMuted(truncateDisplay(i18n.Translate(m.lang, "tui.lookup_another_hint"), m.contentWidth())) + "\n")
		if m.lookupError != "" {
			sb.WriteString(renderError(truncateDisplay(m.lookupError, m.contentWidth())) + "\n")
		}
		content = m.frame(sb.String())

	default:
		return tea.NewView("")
	}
	if m.hasStartupHeader() {
		content = strings.TrimPrefix(content, "\n")
		content = m.renderStartupHeader() + content
	}
	view := tea.NewView(content)
	view.AltScreen = true
	return view
}

func (m Model) hasStartupHeader() bool {
	return m.binaryName != "" || m.version != "" || m.serverURL != ""
}

func (m Model) renderStartupHeader() string {
	if !m.hasStartupHeader() {
		return ""
	}
	identity, server := m.startupHeaderLines()
	width := m.width
	if width < 1 {
		width = 1
	}
	identityLines := wrapStartupHeaderLine(identity, width)
	serverLines := wrapStartupHeaderLine(server, width)
	headerStyle := titleStyle.MarginBottom(0)
	return headerStyle.Render(strings.Join(identityLines, "\n")) + "\n" + valueStyle.Render(strings.Join(serverLines, "\n")) + "\n"
}

func (m Model) startupHeaderHeight() int {
	width := m.width
	if width < 1 {
		width = 1
	}
	identity, server := m.startupHeaderLines()
	return len(wrapStartupHeaderLine(identity, width)) + len(wrapStartupHeaderLine(server, width))
}

func (m Model) startupHeaderLines() (string, string) {
	serverLabel := i18n.Translate(m.lang, "client.version_server_label")
	if serverLabel == "client.version_server_label" {
		serverLabel = "Server"
	}
	return m.binaryName + ": " + m.version, strings.ToLower(serverLabel) + ": " + truncateMiddle(m.serverURL, m.layout.TruncateAt)
}

func wrapStartupHeaderLine(value string, width int) []string {
	if width < 1 {
		return []string{value}
	}
	var lines []string
	line := ""
	for _, r := range value {
		candidate := line + string(r)
		if line != "" && lipgloss.Width(candidate) > width {
			lines = append(lines, line)
			line = string(r)
			continue
		}
		line = candidate
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// frame applies the border and footer chrome allowed by the current layout.
func (m Model) frame(body string) string {
	out := body
	if m.layout.ShowBorders {
		out = borderStyle.Render(strings.TrimRight(body, "\n"))
	}
	if m.layout.ShowFooter {
		out += "\n" + m.renderFooter()
	}
	return "\n" + out + "\n"
}

// sizeModeFor classifies explicit dimensions into a responsive tier using the
// same breakpoints as terminal.GetTerminalSize(), for resize events where the
// dimensions arrive from bubbletea rather than from the TTY.
func sizeModeFor(cols, rows int) terminal.SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return terminal.SizeModeMicro
	case cols < 60 || rows < 16:
		return terminal.SizeModeMinimal
	case cols < 80 || rows < 24:
		return terminal.SizeModeCompact
	case cols < 120 || rows < 40:
		return terminal.SizeModeStandard
	case cols < 200 || rows < 60:
		return terminal.SizeModeWide
	case cols < 400 || rows < 80:
		return terminal.SizeModeUltrawide
	default:
		return terminal.SizeModeMassive
	}
}

// RunWithCmd launches the TUI with an extra initial command (e.g., API fetch).
// The fetchCmd is dispatched alongside Init() so the spinner and fetch run concurrently.
func RunWithCmd(m Model, fetchCmd tea.Cmd) error {
	p := tea.NewProgram(m)
	// Send the fetch command as an initial batch alongside Init().
	go func() {
		msg := fetchCmd()
		p.Send(msg)
	}()
	_, err := p.Run()
	return err
}

// horizontalDivider renders a horizontal divider scaled to width.
// Re-exported here so callers in tui don't need to import layout.go functions.
func horizontalDivider(width int) string {
	if width <= 0 {
		width = 80
	}
	return lipgloss.NewStyle().
		Foreground(lipgloss.Color(activePalette.Border)).
		Render(strings.Repeat("─", width))
}
