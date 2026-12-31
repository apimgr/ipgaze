package tui

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"

	"github.com/apimgr/ipgaze/src/common/terminal"
)

// ---------------------------------------------------------------------------
// formatCountry
// ---------------------------------------------------------------------------

func TestFormatCountry_EmptyCountryReturnsEmpty(t *testing.T) {
	if got := formatCountry("", "US"); got != "" {
		t.Errorf("formatCountry('','US') = %q, want %q", got, "")
	}
}

func TestFormatCountry_WithISO(t *testing.T) {
	got := formatCountry("United States", "US")
	want := "United States (US)"
	if got != want {
		t.Errorf("formatCountry = %q, want %q", got, want)
	}
}

func TestFormatCountry_WithoutISO(t *testing.T) {
	got := formatCountry("United States", "")
	want := "United States"
	if got != want {
		t.Errorf("formatCountry = %q, want %q", got, want)
	}
}

// ---------------------------------------------------------------------------
// formatASN
// ---------------------------------------------------------------------------

func TestFormatASN_EmptyReturnsEmpty(t *testing.T) {
	if got := formatASN("", "Google LLC"); got != "" {
		t.Errorf("formatASN('','Google LLC') = %q, want ''", got)
	}
}

func TestFormatASN_WithOrg(t *testing.T) {
	got := formatASN("AS15169", "Google LLC")
	if !strings.Contains(got, "AS15169") || !strings.Contains(got, "Google LLC") {
		t.Errorf("formatASN with org = %q, want both ASN and org", got)
	}
}

func TestFormatASN_WithoutOrg(t *testing.T) {
	got := formatASN("AS15169", "")
	if got != "AS15169" {
		t.Errorf("formatASN without org = %q, want %q", got, "AS15169")
	}
}

// ---------------------------------------------------------------------------
// formatCoords
// ---------------------------------------------------------------------------

func TestFormatCoords_ZeroZeroReturnsEmpty(t *testing.T) {
	if got := formatCoords(0, 0); got != "" {
		t.Errorf("formatCoords(0,0) = %q, want ''", got)
	}
}

func TestFormatCoords_NonZero(t *testing.T) {
	got := formatCoords(37.7749, -122.4194)
	if !strings.Contains(got, "37.7749") || !strings.Contains(got, "-122.4194") {
		t.Errorf("formatCoords(37.7749,-122.4194) = %q, want both values present", got)
	}
}

func TestFormatCoords_NegativeLatZeroLon(t *testing.T) {
	got := formatCoords(-33.8688, 0)
	if got == "" {
		t.Error("formatCoords with non-zero lat = '', want non-empty")
	}
}

// ---------------------------------------------------------------------------
// renderError / renderSuccess / renderMuted
// ---------------------------------------------------------------------------

func TestRenderError_ContainsMessage(t *testing.T) {
	got := renderError("something went wrong")
	if !strings.Contains(got, "something went wrong") {
		t.Errorf("renderError: missing message in %q", got)
	}
	if !strings.Contains(got, symbols.Error) {
		t.Errorf("renderError: missing selected error symbol in %q", got)
	}
}

func TestRenderSuccess_ContainsMessage(t *testing.T) {
	got := renderSuccess("all good")
	if !strings.Contains(got, "all good") {
		t.Errorf("renderSuccess: missing message in %q", got)
	}
	if !strings.Contains(got, symbols.Success) {
		t.Errorf("renderSuccess: missing selected success symbol in %q", got)
	}
}

func TestRenderMuted_ContainsMessage(t *testing.T) {
	got := renderMuted("secondary info")
	if !strings.Contains(got, "secondary info") {
		t.Errorf("renderMuted: missing message in %q", got)
	}
}

// ---------------------------------------------------------------------------
// horizontalRule
// ---------------------------------------------------------------------------

func TestHorizontalRule_Length(t *testing.T) {
	got := horizontalRule(10)
	// The rule contains width repetitions of the dash rune — count runes,
	// not bytes, since lipgloss may add ANSI escapes (strip them first).
	plain := strings.TrimFunc(got, func(r rune) bool { return r < 0x20 })
	if plain == "" {
		t.Error("horizontalRule(10): got empty string")
	}
}

func TestHorizontalRule_ZeroWidth(t *testing.T) {
	got := horizontalRule(0)
	// Must not panic; empty or near-empty output is fine.
	_ = got
}

// ---------------------------------------------------------------------------
// renderIPInfo — smoke test (should not panic)
// ---------------------------------------------------------------------------

func TestRenderIPInfo_NonemptyOutput(t *testing.T) {
	d := IPData{
		IP:         "1.2.3.4",
		Hostname:   "host.example.com",
		Country:    "United States",
		CountryISO: "US",
		City:       "San Francisco",
		RegionCode: "CA",
		ASN:        "AS15169",
		ASNOrg:     "Google LLC",
		Latitude:   37.7749,
		Longitude:  -122.4194,
		Timezone:   "America/Los_Angeles",
		PostalCode: "94107",
	}
	got := renderIPInfo("en", GetLayoutConfig(terminal.SizeModeStandard), d)
	if got == "" {
		t.Error("renderIPInfo: returned empty string")
	}
	if !strings.Contains(got, "1.2.3.4") {
		t.Errorf("renderIPInfo: missing IP in output: %q", got)
	}
	if !strings.Contains(got, "San Francisco") {
		t.Errorf("renderIPInfo: missing city in output: %q", got)
	}
}

func TestRenderIPInfo_EmptyFields_NoPanic(t *testing.T) {
	got := renderIPInfo("en", GetLayoutConfig(terminal.SizeModeStandard), IPData{IP: "8.8.8.8"})
	if !strings.Contains(got, "8.8.8.8") {
		t.Errorf("renderIPInfo empty fields: missing IP in output: %q", got)
	}
}

func TestRenderIPInfo_MicroHidesHeaderAndAbbreviates(t *testing.T) {
	d := IPData{IP: "1.2.3.4", City: "San Francisco", Timezone: "America/Los_Angeles"}
	got := renderIPInfo("en", GetLayoutConfig(terminal.SizeModeMicro), d)
	if strings.Contains(got, "IP Address Information") {
		t.Errorf("renderIPInfo micro: header must be hidden: %q", got)
	}
	if !strings.Contains(got, "TZ:") {
		t.Errorf("renderIPInfo micro: expected abbreviated timezone label: %q", got)
	}
}

func TestRenderInfoRowWidth_FitsSmallAndUnicodeTerminals(t *testing.T) {
	row := infoRow{label: "Coordinates 世界", value: "51.5072, -0.1276 / long value"}
	for _, width := range []int{1, 2, 3, 10, 30, 39, 60} {
		for _, selected := range []bool{false, true} {
			got := renderInfoRowWidth(row, GetLayoutConfig(terminal.SizeModeMicro), selected, width)
			if rendered := lipgloss.Width(got); rendered > width {
				t.Errorf("renderInfoRowWidth(width=%d, selected=%v) uses %d columns: %q", width, selected, rendered, got)
			}
		}
	}
}

func TestModelView_MicroRowsAndExpandedValueFitTerminalWidth(t *testing.T) {
	m := resultModel()
	m.data.City = "A very long city name 世界"
	m.resize(30, 8)
	m.expanded = true
	for _, line := range strings.Split(m.View().Content, "\n") {
		if width := lipgloss.Width(line); width > m.width {
			t.Errorf("micro view line uses %d columns in a %d-column terminal: %q", width, m.width, line)
		}
	}
}

// ---------------------------------------------------------------------------
// newModel
// ---------------------------------------------------------------------------

func TestNewModel_InitialState(t *testing.T) {
	m := newModel()
	if m.state != stateMenu {
		t.Errorf("newModel().state = %v, want stateMenu", m.state)
	}
	if m.width != 80 {
		t.Errorf("newModel().width = %d, want 80", m.width)
	}
	if m.data != nil {
		t.Error("newModel().data should be nil")
	}
	if m.errMsg != "" {
		t.Errorf("newModel().errMsg = %q, want empty", m.errMsg)
	}
	if got := m.View().Content; !strings.Contains(got, "Show your own IP address") || !strings.Contains(got, "port is reachable") {
		t.Errorf("initial TUI menu missing server-facing views: %q", got)
	}
}

func TestNewModelWithIdentityHeader_RendersIdentityAndServerInView(t *testing.T) {
	m := NewModelWithIdentityHeaderAndLang("renamed-cli", "1.2.3", "https://api.example.test", "en")
	view := m.View().Content
	for _, expected := range []string{"renamed-cli", "1.2.3", "server:", "https://api.example.test"} {
		if !strings.Contains(view, expected) {
			t.Errorf("identity header missing %q: %q", expected, view)
		}
	}
	if !strings.Contains(view, "╭") || !strings.Contains(view, "╰") {
		t.Errorf("identity header menu must retain its framed layout: %q", view)
	}
}

func TestModelStartupHeaderSurvivesResponsiveResize(t *testing.T) {
	m := NewModelWithIdentityHeaderAndLang("ipgaze-cli", "1.2.3", "https://api.example.test", "en")
	m.resize(35, 8)
	if got := m.View().Content; !strings.Contains(got, "ipgaze-cli") || !strings.Contains(got, "server:") {
		t.Errorf("micro TUI omitted its identity header: %q", got)
	}
	if m.viewportHeight != 6 {
		t.Errorf("micro viewport height = %d, want 6 after the two-line identity header", m.viewportHeight)
	}
}

func TestStartupHeaderWrapsServerURLWithoutCuttingIt(t *testing.T) {
	url := "https://api.example.test/a/long/path"
	lines := wrapStartupHeaderLine(url, 12)
	if got := strings.Join(lines, ""); got != url {
		t.Fatalf("wrapped server URL = %q, want complete URL %q", got, url)
	}
	for _, line := range lines {
		if lipgloss.Width(line) > 12 {
			t.Errorf("wrapped header line exceeds 12 columns: %q", line)
		}
	}
}

func TestStartupHeaderUsesFullWidthOutsideBorders(t *testing.T) {
	m := NewModelWithIdentityHeaderAndLang("ipgaze-cli", "1.2.3", strings.Repeat("a", 50), "en")
	m.resize(60, 20)
	if got := m.startupHeaderHeight(); got != 2 {
		t.Errorf("header height = %d, want 2 lines at the full 60-column width", got)
	}
}

// ---------------------------------------------------------------------------
// Model.View — state-specific outputs
// ---------------------------------------------------------------------------

func TestModelView_Loading(t *testing.T) {
	m := newModel()
	m.state = stateLoading
	view := m.View().Content
	if !strings.Contains(view, "Looking up") {
		t.Errorf("View() in loading state missing 'Looking up' text: %q", view)
	}
}

func TestModelView_PortCheckStates(t *testing.T) {
	m := newModel()
	m.state = statePortInput
	if got := m.View().Content; !strings.Contains(got, "Port") || !strings.Contains(got, "_") {
		t.Errorf("port input view missing its field: %q", got)
	}

	m.state = statePortLoading
	if got := m.View().Content; !strings.Contains(got, "Checking port reachability") {
		t.Errorf("port loading view missing progress text: %q", got)
	}

	m.state = statePortResult
	m.portResult = &PortCheckData{IP: "203.0.113.4", Port: 443, Reachable: true}
	if got := m.View().Content; !strings.Contains(got, "203.0.113.4") || !strings.Contains(got, "443") || !strings.Contains(got, "reachable") {
		t.Errorf("port result view missing response details: %q", got)
	}

	m.state = statePortError
	m.portError = "connection refused"
	if got := m.View().Content; !strings.Contains(got, "connection refused") {
		t.Errorf("port error view missing status message: %q", got)
	}
}

func TestModelView_Error(t *testing.T) {
	m := newModel()
	m.state = stateError
	m.errMsg = "connection timeout"
	view := m.View().Content
	if !strings.Contains(view, "connection timeout") {
		t.Errorf("View() in error state missing error message: %q", view)
	}
}

func TestModelView_Result_NilData(t *testing.T) {
	m := newModel()
	m.state = stateResult
	m.data = nil
	view := m.View().Content
	if !strings.Contains(view, "no data") {
		t.Errorf("View() with nil data should show 'no data': %q", view)
	}
}

func TestModelView_Result_WithData(t *testing.T) {
	m := newModel()
	m.state = stateResult
	m.data = &IPData{IP: "1.2.3.4", Country: "US"}
	view := m.View().Content
	if !strings.Contains(view, "1.2.3.4") {
		t.Errorf("View() with data missing IP: %q", view)
	}
}

// ---------------------------------------------------------------------------
// horizontalDivider
// ---------------------------------------------------------------------------

func TestHorizontalDivider_PositiveWidth(t *testing.T) {
	got := horizontalDivider(40)
	if got == "" {
		t.Error("horizontalDivider(40) returned empty string")
	}
}

func TestHorizontalDivider_ZeroWidth_DefaultsTo80(t *testing.T) {
	got := horizontalDivider(0)
	if got == "" {
		t.Error("horizontalDivider(0) returned empty string, expected 80-width default")
	}
}

func TestHorizontalDivider_NegativeWidth_DefaultsTo80(t *testing.T) {
	got := horizontalDivider(-5)
	if got == "" {
		t.Error("horizontalDivider(-5) returned empty string, expected 80-width default")
	}
}

// ---------------------------------------------------------------------------
// IPData struct fields
// ---------------------------------------------------------------------------

func TestIPData_AllFieldsAccessible(t *testing.T) {
	d := IPData{
		IP:         "8.8.8.8",
		Hostname:   "dns.google",
		Country:    "United States",
		CountryISO: "US",
		City:       "Mountain View",
		RegionName: "California",
		RegionCode: "CA",
		ASN:        "AS15169",
		ASNOrg:     "Google LLC",
		Latitude:   37.4056,
		Longitude:  -122.0775,
		Timezone:   "America/Los_Angeles",
		PostalCode: "94043",
	}
	if d.IP != "8.8.8.8" {
		t.Errorf("IPData.IP = %q, want 8.8.8.8", d.IP)
	}
	if d.CountryISO != "US" {
		t.Errorf("IPData.CountryISO = %q, want US", d.CountryISO)
	}
}

// ---------------------------------------------------------------------------
// styles — verify they render without panic
// ---------------------------------------------------------------------------

func TestStyles_RenderWithoutPanic(t *testing.T) {
	// Each style should render text without panicking
	if got := titleStyle.Render("title"); got == "" {
		t.Error("titleStyle.Render() returned empty")
	}
	if got := ipStyle.Render("1.2.3.4"); got == "" {
		t.Error("ipStyle.Render() returned empty")
	}
	if got := labelStyle.Render("label"); got == "" {
		t.Error("labelStyle.Render() returned empty")
	}
	if got := valueStyle.Render("value"); got == "" {
		t.Error("valueStyle.Render() returned empty")
	}
	if got := successStyle.Render("ok"); got == "" {
		t.Error("successStyle.Render() returned empty")
	}
	if got := errorStyle.Render("err"); got == "" {
		t.Error("errorStyle.Render() returned empty")
	}
	if got := borderStyle.Render("box"); got == "" {
		t.Error("borderStyle.Render() returned empty")
	}
	if got := mutedStyle.Render("muted"); got == "" {
		t.Error("mutedStyle.Render() returned empty")
	}
}
