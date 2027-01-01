package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/ipgaze/src/client/api"
	"github.com/apimgr/ipgaze/src/common/i18n"
)

// OwnerTokenCommands connects the owner-token view to the API client.
type OwnerTokenCommands struct {
	Load          func() tea.Cmd
	Issue         func() tea.Cmd
	Primary       func(action string) tea.Cmd
	CreateLinked  func(name, scope, expires string) tea.Cmd
	Linked        func(id, action string) tea.Cmd
	UpdateLinked  func(id, name, expires string) tea.Cmd
	RevokePrimary func(last4 string) tea.Cmd
	RevokeLinked  func(id string) tea.Cmd
}

// OwnerTokenListResultMsg carries masked token metadata from the server.
type OwnerTokenListResultMsg struct {
	List *api.OwnerTokenList
	Err  error
}

// OwnerTokenSecretResultMsg carries a token only after an explicit user action.
type OwnerTokenSecretResultMsg struct {
	Token  string
	Action string
	Err    error
}

// OwnerTokenMutationResultMsg carries a completed token change.
type OwnerTokenMutationResultMsg struct {
	Message string
	Err     error
}

func (m *Model) SetOwnerTokenCommands(commands OwnerTokenCommands) {
	m.ownerTokenCommands = commands
}

func (m Model) renderOwnerTokens() string {
	var sb strings.Builder
	primaryTitle := i18n.Translate(m.lang, "preferences.tokens_primary_heading")
	linkedTitle := i18n.Translate(m.lang, "preferences.tokens_linked_heading")
	if m.layout.ShowHeader {
		sb.WriteString(titleStyle.Render(i18n.Translate(m.lang, "preferences.tokens_title")) + "\n\n")
	}
	if m.ownerTokenLoading {
		sb.WriteString(m.spinner.View() + " " + i18n.Translate(m.lang, "tui.loading") + "\n")
		return sb.String()
	}
	if m.ownerTokenErr != "" {
		sb.WriteString(renderError(truncateDisplay(m.ownerTokenErr, m.contentWidth())) + "\n\n")
	}
	if m.ownerTokenSecret != "" {
		sb.WriteString(labelStyle.Render(i18n.Translate(m.lang, "preferences.tokens_created")) + "\n")
		sb.WriteString(valueStyle.Render(truncateDisplay(m.ownerTokenSecret, m.contentWidth())) + "\n")
	}
	sb.WriteString(labelStyle.Render(primaryTitle) + "\n")
	if m.ownerTokenList == nil || m.ownerTokenList.Primary == nil {
		sb.WriteString(renderMuted(i18n.Translate(m.lang, "preferences.tokens_new_intro")) + "\n")
	} else {
		primary := m.ownerTokenList.Primary
		status := primary.Status
		if status == "active" {
			status = i18n.Translate(m.lang, "preferences.tokens_active")
		}
		sb.WriteString(valueStyle.Render(primary.Masked) + "  " + status + "\n")
	}
	sb.WriteString("\n" + labelStyle.Render(linkedTitle) + "\n")
	if m.ownerTokenList == nil || len(m.ownerTokenList.Linked) == 0 {
		sb.WriteString(renderMuted(i18n.Translate(m.lang, "preferences.tokens_no_linked")) + "\n")
	} else {
		for index, token := range m.ownerTokenList.Linked {
			marker := "  "
			if index == m.ownerTokenCursor {
				marker = "> "
			}
			name := token.Name
			if name == "" {
				name = token.ID
			}
			line := name + "  " + token.Masked + "  " + token.Status
			sb.WriteString(marker + truncateDisplay(line, m.contentWidth()-2) + "\n")
		}
	}
	if m.ownerTokenPrompt != "" {
		sb.WriteString("\n" + labelStyle.Render(m.ownerTokenPrompt) + " " + valueStyle.Render(m.ownerTokenInput) + "_\n")
	}
	if m.ownerTokenMessage != "" {
		sb.WriteString("\n" + renderMuted(truncateDisplay(m.ownerTokenMessage, m.contentWidth())) + "\n")
	}
	sb.WriteString("\n" + renderMuted("v "+i18n.Translate(m.lang, "preferences.tokens_reveal")+"  R "+i18n.Translate(m.lang, "preferences.tokens_rotate")+"  c "+i18n.Translate(m.lang, "preferences.tokens_create")+"  u "+i18n.Translate(m.lang, "preferences.tokens_save")+"  x "+i18n.Translate(m.lang, "preferences.tokens_revoke")+"  i "+i18n.Translate(m.lang, "preferences.tokens_create")+"  r "+i18n.Translate(m.lang, "common.refresh")+"  l "+i18n.Translate(m.lang, "preferences.tokens_reveal")+"  L "+i18n.Translate(m.lang, "preferences.tokens_rotate")+"  d "+i18n.Translate(m.lang, "preferences.tokens_revoke")+"  h "+i18n.Translate(m.lang, "tui.help_back")+"  ? "+i18n.Translate(m.lang, "tui.help_help")+"  q "+i18n.Translate(m.lang, "tui.help_quit")))
	return sb.String()
}

func (m *Model) loadOwnerTokens() tea.Cmd {
	if m.ownerTokenCommands.Load == nil {
		m.ownerTokenErr = i18n.Translate(m.lang, "client.err_no_server")
		return nil
	}
	m.ownerTokenLoading = true
	m.ownerTokenErr = ""
	m.ownerTokenMessage = ""
	m.ownerTokenSecret = ""
	return m.ownerTokenCommands.Load()
}

func (m *Model) runOwnerTokenCommand(command tea.Cmd) tea.Cmd {
	if command == nil {
		m.ownerTokenLoading = false
		m.ownerTokenErr = i18n.Translate(m.lang, "client.err_no_server")
		return nil
	}
	m.ownerTokenLoading = true
	m.ownerTokenErr = ""
	return command
}

func (m *Model) handleOwnerTokenKey(key string, text string) tea.Cmd {
	if m.ownerTokenPrompt != "" {
		switch key {
		case "esc":
			m.ownerTokenPrompt = ""
			m.ownerTokenInput = ""
			m.ownerTokenConfirm = ""
			m.ownerTokenPendingID = ""
			m.ownerTokenPendingName = ""
			m.ownerTokenPendingScope = ""
			return nil
		case "backspace":
			if runes := []rune(m.ownerTokenInput); len(runes) > 0 {
				m.ownerTokenInput = string(runes[:len(runes)-1])
			}
		case "enter":
			input := strings.TrimSpace(m.ownerTokenInput)
			if m.ownerTokenConfirm == "primary" && m.ownerTokenCommands.RevokePrimary != nil {
				m.ownerTokenPrompt = ""
				m.ownerTokenInput = ""
				m.ownerTokenConfirm = ""
				return m.runOwnerTokenCommand(m.ownerTokenCommands.RevokePrimary(input))
			}
			if m.ownerTokenConfirm == "create-name" {
				m.ownerTokenPendingName = input
				m.ownerTokenPrompt = linkedScopePrompt(m.lang)
				m.ownerTokenInput = ""
				m.ownerTokenConfirm = "create-scope"
				return nil
			}
			if m.ownerTokenConfirm == "create-scope" {
				m.ownerTokenPendingScope = input
				if m.ownerTokenPendingScope == "" {
					m.ownerTokenPendingScope = api.OwnerTokenScopeReadWrite
				}
				m.ownerTokenPrompt = linkedExpiryPrompt(m.lang, false)
				m.ownerTokenInput = ""
				m.ownerTokenConfirm = "create-expiry"
				return nil
			}
			if m.ownerTokenConfirm == "create-expiry" && m.ownerTokenCommands.CreateLinked != nil {
				expires := input
				if expires == "" {
					expires = "never"
				}
				m.ownerTokenPrompt = ""
				m.ownerTokenInput = ""
				m.ownerTokenConfirm = ""
				name, scope := m.ownerTokenPendingName, m.ownerTokenPendingScope
				m.ownerTokenPendingName = ""
				m.ownerTokenPendingScope = ""
				return m.runOwnerTokenCommand(m.ownerTokenCommands.CreateLinked(name, scope, expires))
			}
			if m.ownerTokenConfirm == "update-name" {
				m.ownerTokenPendingName = input
				m.ownerTokenPrompt = linkedExpiryPrompt(m.lang, true)
				m.ownerTokenInput = ""
				m.ownerTokenConfirm = "update-expiry"
				return nil
			}
			if m.ownerTokenConfirm == "update-expiry" && m.ownerTokenCommands.UpdateLinked != nil {
				m.ownerTokenPrompt = ""
				m.ownerTokenInput = ""
				m.ownerTokenConfirm = ""
				id, name := m.ownerTokenPendingID, m.ownerTokenPendingName
				m.ownerTokenPendingID = ""
				m.ownerTokenPendingName = ""
				return m.runOwnerTokenCommand(m.ownerTokenCommands.UpdateLinked(id, name, input))
			}
			m.ownerTokenPrompt = ""
			m.ownerTokenInput = ""
		case "ctrl+c":
			m.state = stateMenu
			m.ownerTokenPrompt = ""
			m.ownerTokenInput = ""
			m.ownerTokenConfirm = ""
			m.ownerTokenPendingID = ""
			m.ownerTokenPendingName = ""
			m.ownerTokenPendingScope = ""
		default:
			m.ownerTokenInput += text
		}
		return nil
	}
	switch key {
	case "q", "Q", "ctrl+c":
		return tea.Quit
	case "?":
		m.previousState = stateOwnerTokens
		m.state = stateHelp
		return nil
	case "esc", "h":
		m.state = stateMenu
		m.ownerTokenConfirm = ""
		m.ownerTokenPrompt = ""
		m.ownerTokenPendingID = ""
		m.ownerTokenPendingName = ""
		m.ownerTokenPendingScope = ""
		return nil
	case "r":
		return m.loadOwnerTokens()
	case "i":
		if m.ownerTokenCommands.Issue != nil {
			return m.runOwnerTokenCommand(m.ownerTokenCommands.Issue())
		}
	case "v":
		if m.ownerTokenCommands.Primary != nil {
			return m.runOwnerTokenCommand(m.ownerTokenCommands.Primary("reveal"))
		}
	case "R":
		m.ownerTokenConfirm = "primary-rotate"
		m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_rotate_confirm") + " (y/N)"
	case "c":
		m.ownerTokenPrompt = i18n.Translate(m.lang, "preferences.tokens_name")
		m.ownerTokenInput = ""
		m.ownerTokenPendingName = ""
		m.ownerTokenPendingScope = ""
		m.ownerTokenConfirm = "create-name"
	case "x":
		if m.ownerTokenList != nil && m.ownerTokenList.Primary != nil {
			masked := m.ownerTokenList.Primary.Masked
			last4 := masked
			if len(masked) >= 4 {
				last4 = masked[len(masked)-4:]
			}
			m.ownerTokenPrompt = i18n.TranslateFormat(m.lang, "preferences.tokens_revoke_primary_confirm", "last4", last4)
			m.ownerTokenInput = ""
			m.ownerTokenConfirm = "primary"
		}
	case "j", "down":
		if m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked)-1 {
			m.ownerTokenCursor++
		}
	case "k", "up":
		if m.ownerTokenCursor > 0 {
			m.ownerTokenCursor--
		}
	case "d":
		if m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked) {
			m.ownerTokenConfirm = "linked-revoke"
			m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_revoke_confirm") + " (y/N)"
		}
	case "y":
		if m.ownerTokenConfirm == "primary-rotate" && m.ownerTokenCommands.Primary != nil {
			m.ownerTokenConfirm = ""
			m.ownerTokenMessage = ""
			return m.runOwnerTokenCommand(m.ownerTokenCommands.Primary("rotate"))
		}
		if m.ownerTokenConfirm == "linked-rotate" && m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked) && m.ownerTokenCommands.Linked != nil {
			m.ownerTokenConfirm = ""
			m.ownerTokenMessage = ""
			return m.runOwnerTokenCommand(m.ownerTokenCommands.Linked(m.ownerTokenList.Linked[m.ownerTokenCursor].ID, "rotate"))
		}
		if m.ownerTokenConfirm == "linked-revoke" && m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked) && m.ownerTokenCommands.RevokeLinked != nil {
			m.ownerTokenConfirm = ""
			m.ownerTokenMessage = ""
			return m.runOwnerTokenCommand(m.ownerTokenCommands.RevokeLinked(m.ownerTokenList.Linked[m.ownerTokenCursor].ID))
		}
	case "n":
		if m.ownerTokenConfirm != "" {
			m.ownerTokenConfirm = ""
			m.ownerTokenMessage = ""
		}
	case "l":
		if m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked) && m.ownerTokenCommands.Linked != nil {
			return m.runOwnerTokenCommand(m.ownerTokenCommands.Linked(m.ownerTokenList.Linked[m.ownerTokenCursor].ID, "reveal"))
		}
	case "L":
		if m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked) {
			m.ownerTokenConfirm = "linked-rotate"
			m.ownerTokenMessage = i18n.Translate(m.lang, "preferences.tokens_rotate_confirm") + " (y/N)"
		}
	case "u":
		if m.ownerTokenList != nil && m.ownerTokenCursor < len(m.ownerTokenList.Linked) {
			m.ownerTokenPrompt = i18n.Translate(m.lang, "preferences.tokens_name")
			m.ownerTokenInput = m.ownerTokenList.Linked[m.ownerTokenCursor].Name
			m.ownerTokenPendingID = m.ownerTokenList.Linked[m.ownerTokenCursor].ID
			m.ownerTokenPendingName = ""
			m.ownerTokenConfirm = "update-name"
		}
	}
	return nil
}

func linkedScopePrompt(lang string) string {
	return i18n.Translate(lang, "preferences.tokens_scope") + " [" +
		i18n.Translate(lang, "preferences.tokens_scope_read") + ": " + api.OwnerTokenScopeRead + "; " +
		i18n.Translate(lang, "preferences.tokens_scope_read_write") + ": " + api.OwnerTokenScopeReadWrite + "; " +
		i18n.Translate(lang, "common.default") + ": " + api.OwnerTokenScopeReadWrite + "]"
}

func linkedExpiryPrompt(lang string, optional bool) string {
	prompt := i18n.Translate(lang, "preferences.tokens_expiry") + " [never/7d/30d/90d/1y]"
	if optional {
		return prompt + " (" + i18n.Translate(lang, "common.optional") + ")"
	}
	return prompt + " (" + i18n.Translate(lang, "common.default") + ": never)"
}
