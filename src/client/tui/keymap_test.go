package tui

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/apimgr/ipgaze/src/client/api"
)

// resultModel returns a model in the result state with a full row set so
// cursor movement and filtering have something to act on.
func resultModel() Model {
	m := newModelWithLang("en")
	m.state = stateResult
	m.data = &IPData{
		IP:         "1.2.3.4",
		Hostname:   "host.example.com",
		Country:    "United States",
		CountryISO: "US",
		City:       "San Francisco",
		RegionName: "California",
		RegionCode: "CA",
		PostalCode: "94107",
		Timezone:   "America/Los_Angeles",
		ASN:        "AS15169",
		ASNOrg:     "Google LLC",
		Latitude:   37.7749,
		Longitude:  -122.4194,
	}
	return m
}

func runeKey(r rune) tea.KeyPressMsg {
	return tea.KeyPressMsg(tea.Key{Code: r, Text: string(r)})
}

func press(t *testing.T, m Model, keys ...tea.KeyPressMsg) Model {
	t.Helper()
	var next tea.Model = m
	for _, k := range keys {
		next, _ = next.Update(k)
	}
	updated, ok := next.(Model)
	if !ok {
		t.Fatalf("Update returned %T, want tui.Model", next)
	}
	return updated
}

func TestKeyMap_QuestionMarkTogglesHelp(t *testing.T) {
	m := press(t, resultModel(), runeKey('?'))
	if m.state != stateHelp {
		t.Fatalf("after '?': state = %v, want stateHelp", m.state)
	}
	if !strings.Contains(m.View().Content, "Keyboard Shortcuts") {
		t.Errorf("help view missing its title: %q", m.View().Content)
	}

	m = press(t, m, runeKey('?'))
	if m.state != stateResult {
		t.Errorf("after second '?': state = %v, want stateResult", m.state)
	}
}

func TestTUIViewInventoryIncludesEveryServerFacingCommandInHelpOrder(t *testing.T) {
	got := ViewInventory()
	want := []string{"lookup", "port-check", "owner-tokens", "update-check", "update-install"}
	if len(got) != len(want) {
		t.Fatalf("view inventory = %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("view inventory[%d] = %q, want %q", index, got[index], want[index])
		}
	}
}

func TestUpdateCheckMenuRunsServerCommandAndRendersResult(t *testing.T) {
	m := newModel()
	called := false
	m.SetUpdateCheckCommand(func() tea.Cmd {
		called = true
		return func() tea.Msg { return UpdateCheckResultMsg{Message: "Update available: 1.0.0 to 1.1.0"} }
	})
	updated, command := m.Update(runeKey('4'))
	m = updated.(Model)
	if !called || m.state != stateUpdateChecking {
		t.Fatalf("update menu selection called=%t state=%v, want called and checking", called, m.state)
	}
	updated, _ = m.Update(command())
	result, ok := updated.(Model)
	if !ok || result.state != stateUpdateResult || !strings.Contains(result.View().Content, "1.0.0 to 1.1.0") || !strings.Contains(result.View().Content, "[i]") {
		t.Fatalf("update check result = %#v, want rendered available version", updated)
	}
}

func TestUpdateInstallRequiresConfirmationAndShowsResult(t *testing.T) {
	m := newModel()
	m.state = stateUpdateResult
	called := false
	m.SetUpdateInstallCommand(func() tea.Cmd {
		called = true
		return func() tea.Msg { return UpdateInstallResultMsg{Message: "Update complete."} }
	})

	m = press(t, m, runeKey('i'))
	if m.state != stateUpdateConfirm {
		t.Fatalf("install shortcut state = %v, want confirmation", m.state)
	}
	m = press(t, m, runeKey('n'))
	if m.state != stateUpdateResult || called {
		t.Fatalf("cancelled install state=%v called=%t, want result and no install", m.state, called)
	}

	m = press(t, m, runeKey('i'))
	updated, command := m.Update(runeKey('y'))
	m = updated.(Model)
	if !called || m.state != stateUpdateInstalling || command == nil {
		t.Fatalf("confirmed install called=%t state=%v command=%v", called, m.state, command != nil)
	}
	updated, _ = m.Update(command())
	result, ok := updated.(Model)
	if !ok || result.state != stateUpdateResult || !strings.Contains(result.View().Content, "Update complete.") {
		t.Fatalf("install result = %#v, want rendered completed update", updated)
	}
}

func TestUpdateInstallErrorRendersFailureState(t *testing.T) {
	m := newModel()
	m.state = stateUpdateInstalling
	updated, _ := m.Update(UpdateInstallResultMsg{Err: errors.New("download failed")})
	result, ok := updated.(Model)
	if !ok || result.state != stateUpdateError || !strings.Contains(result.View().Content, "download failed") {
		t.Fatalf("install error = %#v, want rendered failure state", updated)
	}
}

func TestOwnerTokenCreateViewPassesScopeAndExpiry(t *testing.T) {
	m := newModel()
	m.state = stateOwnerTokens
	var gotName, gotScope, gotExpiry string
	m.SetOwnerTokenCommands(OwnerTokenCommands{
		CreateLinked: func(name, scope, expires string) tea.Cmd {
			gotName, gotScope, gotExpiry = name, scope, expires
			return func() tea.Msg { return OwnerTokenMutationResultMsg{Message: "linked_created"} }
		},
	})
	m = press(t, m, runeKey('c'), runeKey('c'), runeKey('i'), runeKey(' '), runeKey('r'), runeKey('e'), runeKey('a'), runeKey('d'), runeKey('e'), runeKey('r'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.ownerTokenConfirm != "create-scope" {
		t.Fatalf("after token name, prompt state = %q, want create-scope", m.ownerTokenConfirm)
	}
	m = press(t, m, runeKey('r'), runeKey('e'), runeKey('a'), runeKey('d'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.ownerTokenConfirm != "create-expiry" {
		t.Fatalf("after token scope, prompt state = %q, want create-expiry", m.ownerTokenConfirm)
	}
	m = press(t, m, runeKey('3'), runeKey('0'), runeKey('d'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if gotName != "ci reader" || gotScope != api.OwnerTokenScopeRead || gotExpiry != "30d" {
		t.Fatalf("CreateLinked args = (%q, %q, %q), want (ci reader, read, 30d)", gotName, gotScope, gotExpiry)
	}
}

func TestOwnerTokenUpdateViewPassesExpiry(t *testing.T) {
	m := newModel()
	m.state = stateOwnerTokens
	m.ownerTokenList = &api.OwnerTokenList{Linked: []api.OwnerToken{{ID: "token-id", Name: "automation"}}}
	var gotID, gotName, gotExpiry string
	m.SetOwnerTokenCommands(OwnerTokenCommands{
		UpdateLinked: func(id, name, expires string) tea.Cmd {
			gotID, gotName, gotExpiry = id, name, expires
			return func() tea.Msg { return OwnerTokenMutationResultMsg{Message: "linked_updated"} }
		},
	})
	m = press(t, m, runeKey('u'))
	for range m.ownerTokenInput {
		m = press(t, m, tea.KeyPressMsg(tea.Key{Code: tea.KeyBackspace}))
	}
	m = press(t, m, runeKey('w'), runeKey('o'), runeKey('r'), runeKey('k'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.ownerTokenConfirm != "update-expiry" {
		t.Fatalf("after token name, prompt state = %q, want update-expiry", m.ownerTokenConfirm)
	}
	m = press(t, m, runeKey('9'), runeKey('0'), runeKey('d'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if gotID != "token-id" || gotName != "work" || gotExpiry != "90d" {
		t.Fatalf("UpdateLinked args = (%q, %q, %q), want (token-id, work, 90d)", gotID, gotName, gotExpiry)
	}
}

func TestTUIAPIErrorStatusUsesOnlyAPIMessage(t *testing.T) {
	apiErr := &api.APIError{
		StatusCode: 422,
		Body:       `{"message":"Port is outside the allowed range","error":"VALIDATION_FAILED"}`,
	}
	lookup := newModel()
	lookup.state = stateLoading
	updated, _ := lookup.Update(IPErrorMsg{Err: apiErr})
	lookup = updated.(Model)
	if lookup.errMsg != "Port is outside the allowed range" {
		t.Fatalf("lookup status = %q, want the API message", lookup.errMsg)
	}

	port := newModel()
	port.state = statePortLoading
	updated, _ = port.Update(PortCheckErrorMsg{Err: apiErr})
	port = updated.(Model)
	if port.portError != "Port is outside the allowed range" {
		t.Fatalf("port status = %q, want the API message", port.portError)
	}
}

func TestKeyMap_ExplicitIPLookupValidatesAndRendersResult(t *testing.T) {
	for _, address := range []string{"198.51.100.19", "2001:db8::19"} {
		m := resultModel()
		m = press(t, m, runeKey('a'))
		if m.state != stateLookupInput {
			t.Fatalf("address %q: state = %v, want stateLookupInput", address, m.state)
		}
		for _, r := range address {
			m = press(t, m, runeKey(r))
		}
		called := ""
		m.SetLookupCommand(func(ip string) tea.Cmd {
			called = ip
			return func() tea.Msg {
				return IPResultMsg{Data: &IPData{IP: ip, Country: "Example"}}
			}
		})
		var next tea.Model = m
		var command tea.Cmd
		var updated tea.Model
		updated, command = next.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
		if command == nil {
			t.Fatalf("address %q: valid submission returned no request command", address)
		}
		if called != address {
			t.Fatalf("request address = %q, want %q", called, address)
		}
		loading, ok := updated.(Model)
		if !ok || loading.state != stateLookupLoading {
			t.Fatalf("address %q: submission model = %#v, want stateLookupLoading", address, updated)
		}
		completed, _ := loading.Update(command())
		result, ok := completed.(Model)
		if !ok || result.state != stateResult || result.data == nil || result.data.IP != address {
			t.Fatalf("address %q: completed model = %#v, want displayed lookup result", address, completed)
		}
		if !strings.Contains(result.View().Content, address) {
			t.Errorf("address %q: result view missing requested address: %q", address, result.View().Content)
		}
	}
}

func TestKeyMap_ExplicitIPLookupRejectsInvalidAddressWithoutRequest(t *testing.T) {
	m := press(t, resultModel(), runeKey('a'), runeKey('n'), runeKey('o'), runeKey('t'), runeKey('a'), runeKey('n'), runeKey('i'), runeKey('p'))
	called := false
	m.SetLookupCommand(func(string) tea.Cmd {
		called = true
		return func() tea.Msg { return IPResultMsg{Data: &IPData{IP: "203.0.113.2"}} }
	})
	updated, command := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	got, ok := updated.(Model)
	if !ok {
		t.Fatalf("Update returned %T, want tui.Model", updated)
	}
	if got.state != stateLookupInput || command != nil || called {
		t.Fatalf("invalid address submitted request: state=%v command=%v called=%v", got.state, command != nil, called)
	}
	if got.lookupError == "" || !strings.Contains(got.View().Content, got.lookupError) {
		t.Fatalf("invalid address has no visible validation error: %q", got.View().Content)
	}
}

func TestHelpListsExplicitIPLookupBinding(t *testing.T) {
	m := press(t, resultModel(), runeKey('?'))
	if got := m.View().Content; !strings.Contains(got, "a") || !strings.Contains(got, "Look up an IP address") {
		t.Fatalf("help view missing explicit lookup binding: %q", got)
	}
}

func TestKeyMap_PortCheckMenuValidatesAndRunsRequest(t *testing.T) {
	m := press(t, newModel(), tea.KeyPressMsg(tea.Key{Code: tea.KeyDown}), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.state != statePortInput {
		t.Fatalf("selected port check state = %v, want statePortInput", m.state)
	}
	m = press(t, m, runeKey('6'), runeKey('5'), runeKey('5'), runeKey('3'), runeKey('6'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.state != statePortInput || !strings.Contains(m.portError, "1 to 65535") {
		t.Fatalf("invalid port state/error = %v/%q", m.state, m.portError)
	}

	m = press(t, m, tea.KeyPressMsg(tea.Key{Code: tea.KeyBackspace}), runeKey('5'))
	var requested uint64
	m.SetPortCheckCommand(func(port uint64) tea.Cmd {
		requested = port
		return func() tea.Msg {
			return PortCheckResultMsg{Data: &PortCheckData{IP: "203.0.113.4", Port: port, Reachable: true}}
		}
	})
	var next tea.Model = m
	var command tea.Cmd
	next, command = next.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if command == nil {
		t.Fatal("valid port submission returned no server command")
	}
	if requested != 65535 {
		t.Errorf("requested port = %d, want 65535", requested)
	}
	loading, ok := next.(Model)
	if !ok || loading.state != statePortLoading {
		t.Fatalf("submission model = %#v, want statePortLoading", next)
	}
	updated, _ := loading.Update(command())
	result, ok := updated.(Model)
	if !ok || result.state != statePortResult || result.portResult == nil || !result.portResult.Reachable {
		t.Fatalf("request result model = %#v, want reachable statePortResult", updated)
	}
	if !strings.Contains(result.View().Content, "203.0.113.4") {
		t.Errorf("port result view missing returned IP: %q", result.View().Content)
	}
}

func TestIPLookupCompletionDoesNotInterruptPortCheckInput(t *testing.T) {
	m := newModel()
	m.state = statePortInput
	updated, _ := m.Update(IPResultMsg{Data: &IPData{IP: "203.0.113.4"}})
	got, ok := updated.(Model)
	if !ok {
		t.Fatalf("Update returned %T, want tui.Model", updated)
	}
	if got.state != statePortInput {
		t.Errorf("late IP lookup changed port input state to %v", got.state)
	}
}

func TestHelpKeepsCompletedLoadingViewAsReturnTarget(t *testing.T) {
	m := press(t, newModel(), runeKey('?'))
	if m.state != stateHelp {
		t.Fatalf("help state = %v, want stateHelp", m.state)
	}
	updated, _ := m.Update(IPResultMsg{Data: &IPData{IP: "203.0.113.4"}})
	m = updated.(Model)
	if m.state != stateHelp || m.previousState != stateMenu {
		t.Fatalf("menu completion changed help state/return target: %v/%v", m.state, m.previousState)
	}

	m.state = statePortLoading
	m = press(t, m, runeKey('?'))
	updated, _ = m.Update(PortCheckResultMsg{Data: &PortCheckData{IP: "203.0.113.4", Port: 443, Reachable: true}})
	m = updated.(Model)
	if m.state != stateHelp || m.previousState != statePortResult {
		t.Fatalf("port completion changed help state/return target: %v/%v", m.state, m.previousState)
	}
	m = press(t, m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
	if m.state != statePortResult {
		t.Fatalf("after closing help, state = %v, want statePortResult", m.state)
	}
}

func TestKeyMap_SlashStartsSearchAndFilters(t *testing.T) {
	m := press(t, resultModel(), runeKey('/'))
	if !m.searching {
		t.Fatal("after '/': searching = false, want true")
	}

	m = press(t, m, runeKey('c'), runeKey('i'), runeKey('t'), runeKey('y'))
	if m.searchQuery != "city" {
		t.Fatalf("searchQuery = %q, want %q", m.searchQuery, "city")
	}

	rows := m.visibleRows()
	if len(rows) != 1 || rows[0].label != "City" {
		t.Fatalf("filtered rows = %+v, want only the City row", rows)
	}

	m = press(t, m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.searching {
		t.Error("enter should commit the search and leave search mode")
	}

	m = press(t, m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
	if m.searchQuery != "" {
		t.Errorf("esc should clear the committed query, got %q", m.searchQuery)
	}
}

func TestKeyMap_SearchEscapeClearsQuery(t *testing.T) {
	m := press(t, resultModel(), runeKey('/'), runeKey('a'), tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
	if m.searching {
		t.Error("esc in search mode should leave search mode")
	}
	if m.searchQuery != "" {
		t.Errorf("esc in search mode should clear the query, got %q", m.searchQuery)
	}
}

func TestKeyMap_JKMoveCursor(t *testing.T) {
	m := resultModel()
	m.clampCursor()
	if m.cursor != 0 {
		t.Fatalf("initial cursor = %d, want 0", m.cursor)
	}

	m = press(t, m, runeKey('j'), runeKey('j'))
	if m.cursor != 2 {
		t.Errorf("after 'jj': cursor = %d, want 2", m.cursor)
	}

	m = press(t, m, runeKey('k'))
	if m.cursor != 1 {
		t.Errorf("after 'k': cursor = %d, want 1", m.cursor)
	}

	m = press(t, m, runeKey('k'), runeKey('k'), runeKey('k'))
	if m.cursor != 0 {
		t.Errorf("'k' past the top: cursor = %d, want it clamped to 0", m.cursor)
	}
}

func TestKeyMap_GJumpsToFirstAndLast(t *testing.T) {
	m := resultModel()
	last := len(m.visibleRows()) - 1
	if last < 1 {
		t.Fatalf("test fixture produced %d rows, need at least 2", last+1)
	}

	m = press(t, m, runeKey('G'))
	if m.cursor != last {
		t.Errorf("after 'G': cursor = %d, want %d", m.cursor, last)
	}

	m = press(t, m, runeKey('g'))
	if m.cursor != 0 {
		t.Errorf("after 'g': cursor = %d, want 0", m.cursor)
	}
}

func TestKeyMap_LExpandsAndHCollapses(t *testing.T) {
	m := press(t, resultModel(), runeKey('l'))
	if !m.expanded {
		t.Fatal("after 'l': expanded = false, want true")
	}
	m = press(t, m, runeKey('h'))
	if m.expanded {
		t.Error("after 'h': expanded = true, want false")
	}
}

func TestKeyMap_QQuits(t *testing.T) {
	var next tea.Model = resultModel()
	next, cmd := next.Update(runeKey('q'))
	if cmd == nil {
		t.Fatal("'q' should return a quit command")
	}
	if _, ok := next.(Model); !ok {
		t.Fatalf("Update returned %T, want tui.Model", next)
	}
}

func TestWindowSizeMsg_RecalculatesLayout(t *testing.T) {
	m := resultModel()
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 30, Height: 8})
	got, ok := updated.(Model)
	if !ok {
		t.Fatalf("Update returned %T, want tui.Model", updated)
	}
	if got.width != 30 || got.height != 8 {
		t.Errorf("size = %dx%d, want 30x8", got.width, got.height)
	}
	if !got.layout.UseAbbrev {
		t.Error("a 30x8 terminal should select an abbreviating layout")
	}
}
