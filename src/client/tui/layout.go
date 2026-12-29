package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/terminal"
)

// LayoutConfig provides TUI-specific layout settings derived from a
// terminal.SizeMode, per AI.md PART 32 "TUI Responsive Layout".
type LayoutConfig struct {
	ShowBorders    bool
	ShowHeader     bool
	ShowFooter     bool
	ShowSidebar    bool
	SidebarWidth   int
	MaxColumns     int
	TruncateAt     int
	UseAbbrev      bool
	VerticalScroll bool
	MultiPane      bool
	TileLayout     bool
}

// Spacing units used by the responsive TUI layout.
const (
	SpaceXS = 1
	SpaceS  = 2
	SpaceM  = 4
	SpaceL  = 6
	SpaceXL = 8
)

// GetSpacingForMode returns the horizontal spacing unit for a terminal tier.
func GetSpacingForMode(mode terminal.SizeMode) int {
	switch mode {
	case terminal.SizeModeMicro, terminal.SizeModeMinimal:
		return SpaceXS
	case terminal.SizeModeCompact:
		return SpaceS
	case terminal.SizeModeStandard:
		return SpaceM
	case terminal.SizeModeWide:
		return SpaceL
	default:
		return SpaceXL
	}
}

// layoutConfigs holds the exact per-SizeMode values given in AI.md PART 32.
var layoutConfigs = map[terminal.SizeMode]LayoutConfig{
	terminal.SizeModeMicro: {
		ShowBorders:    false,
		ShowHeader:     false,
		ShowFooter:     false,
		ShowSidebar:    false,
		MaxColumns:     2,
		TruncateAt:     30,
		UseAbbrev:      true,
		VerticalScroll: true,
	},
	terminal.SizeModeMinimal: {
		ShowBorders:    false,
		ShowHeader:     true,
		ShowFooter:     true,
		ShowSidebar:    false,
		MaxColumns:     3,
		TruncateAt:     40,
		UseAbbrev:      true,
		VerticalScroll: true,
	},
	terminal.SizeModeCompact: {
		ShowBorders:    true,
		ShowHeader:     true,
		ShowFooter:     true,
		ShowSidebar:    false,
		MaxColumns:     4,
		TruncateAt:     60,
		UseAbbrev:      false,
		VerticalScroll: true,
	},
	terminal.SizeModeStandard: {
		ShowBorders:    true,
		ShowHeader:     true,
		ShowFooter:     true,
		ShowSidebar:    false,
		MaxColumns:     6,
		TruncateAt:     80,
		UseAbbrev:      false,
		VerticalScroll: true,
	},
	terminal.SizeModeWide: {
		ShowBorders:    true,
		ShowHeader:     true,
		ShowFooter:     true,
		ShowSidebar:    true,
		SidebarWidth:   30,
		MaxColumns:     8,
		TruncateAt:     120,
		UseAbbrev:      false,
		VerticalScroll: true,
	},
	terminal.SizeModeUltrawide: {
		ShowBorders:  true,
		ShowHeader:   true,
		ShowFooter:   true,
		ShowSidebar:  true,
		SidebarWidth: 40,
		MaxColumns:   12,
		TruncateAt:   200,
		UseAbbrev:    false,
		// Full content is visible at this width, so no scrolling is needed.
		VerticalScroll: false,
		MultiPane:      true,
	},
	terminal.SizeModeMassive: {
		ShowBorders:  true,
		ShowHeader:   true,
		ShowFooter:   true,
		ShowSidebar:  true,
		SidebarWidth: 50,
		MaxColumns:   20,
		// Zero means never truncate.
		TruncateAt:     0,
		UseAbbrev:      false,
		VerticalScroll: false,
		MultiPane:      true,
		TileLayout:     true,
	},
}

// GetLayoutConfig returns the layout configuration for a SizeMode.
// Unknown modes fall back to the Standard tier.
func GetLayoutConfig(mode terminal.SizeMode) LayoutConfig {
	if cfg, ok := layoutConfigs[mode]; ok {
		return cfg
	}
	return layoutConfigs[terminal.SizeModeStandard]
}

// infoRow is a single label/value pair rendered in the IP information view.
type infoRow struct {
	label string
	value string
}

// buildInfoRows returns the translated, non-empty label/value rows for an IP
// lookup result. Labels are abbreviated when the layout requests it.
func buildInfoRows(lang string, layout LayoutConfig, d IPData) []infoRow {
	fields := []struct {
		key   string
		value string
	}{
		{"hostname", d.Hostname},
		{"country", formatCountry(d.Country, d.CountryISO)},
		{"country_eu", formatOptionalBool(lang, d.CountryEU)},
		{"city", d.City},
		{"region", formatRegion(d.RegionName, d.RegionCode)},
		{"postal_code", d.PostalCode},
		{"timezone", d.Timezone},
		{"asn", formatASN(d.ASN, d.ASNOrg)},
		{"coordinates", formatCoords(d.Latitude, d.Longitude)},
		{"vpn", formatOptionalBool(lang, d.IsVPN)},
		{"proxy", formatOptionalBool(lang, d.IsProxy)},
		{"tor", formatOptionalBool(lang, d.IsTor)},
		{"tor_hidden_service", formatOptionalBool(lang, d.IsTorHiddenService)},
	}

	rows := make([]infoRow, 0, len(fields))
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		key := "tui.field_" + f.key
		if layout.UseAbbrev {
			key = "tui.abbrev_" + f.key
		}
		rows = append(rows, infoRow{label: i18n.Translate(lang, key), value: f.value})
	}
	return rows
}

func formatOptionalBool(lang string, value *bool) string {
	if value == nil {
		return ""
	}
	key := "tui.status_no"
	if *value {
		key = "tui.status_yes"
	}
	return i18n.Translate(lang, key)
}

// renderIPInfo renders an IP lookup result, honouring the layout's header,
// border, and truncation settings.
func renderIPInfo(lang string, layout LayoutConfig, d IPData) string {
	var sb strings.Builder

	if layout.ShowHeader {
		sb.WriteString(titleStyle.Render(i18n.Translate(lang, "tui.title")) + "\n\n")
	}

	ip := truncate(d.IP, layout.TruncateAt)
	if layout.ShowBorders {
		sb.WriteString(borderStyle.Render(ipStyle.Render(ip)) + "\n\n")
	} else {
		sb.WriteString(ipStyle.Render(ip) + "\n\n")
	}

	for _, row := range buildInfoRows(lang, layout, d) {
		sb.WriteString(renderInfoRow(row, layout, false))
		sb.WriteString("\n")
	}

	return sb.String()
}

// renderInfoRow renders one label/value row. selected rows are highlighted
// with a cursor marker; values are truncated to the layout's TruncateAt.
func renderInfoRow(row infoRow, layout LayoutConfig, selected bool) string {
	return renderInfoRowWidth(row, layout, selected, 0)
}

// renderInfoRowWidth also budgets the label and value against the actual
// available terminal width, so small tiers cannot overflow horizontally.
func renderInfoRowWidth(row infoRow, layout LayoutConfig, selected bool, width int) string {
	marker := "  "
	if selected {
		marker = "> "
	}
	label := row.label + ":"
	labelWidth := 16
	separator := " "
	if width > 0 {
		if width < 4 {
			marker = ""
		}
		if width < lipgloss.Width(marker)+2 {
			separator = ""
		}
		markerWidth := lipgloss.Width(marker)
		labelWidth = width - markerWidth - lipgloss.Width(separator)
		if labelWidth < 1 {
			labelWidth = 1
		}
		if labelWidth > 16 {
			labelWidth = 16
		}
		label = truncateDisplay(label, labelWidth)
	}
	valueWidth := layout.TruncateAt
	if width > 0 {
		available := width - lipgloss.Width(marker) - labelWidth - lipgloss.Width(separator)
		if available < 0 {
			available = 0
		}
		if valueWidth <= 0 || valueWidth > available {
			valueWidth = available
		}
	}
	value := row.value
	if width > 0 && valueWidth == 0 {
		value = ""
	} else {
		value = truncateDisplay(value, valueWidth)
	}
	line := marker + labelStyle.Width(labelWidth).Render(label) + separator + valueStyle.Render(value)
	if selected {
		return selectedStyle.Render(line)
	}
	return line
}

func truncateDisplay(s string, maxWidth int) string {
	if maxWidth <= 0 || lipgloss.Width(s) <= maxWidth {
		return s
	}
	ellipsis := "..."
	if maxWidth <= lipgloss.Width(ellipsis) {
		ellipsis = strings.Repeat(".", maxWidth)
		maxWidth = 0
	} else {
		maxWidth -= lipgloss.Width(ellipsis)
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		part := string(r)
		partWidth := lipgloss.Width(part)
		if used+partWidth > maxWidth {
			break
		}
		b.WriteString(part)
		used += partWidth
	}
	b.WriteString(ellipsis)
	return b.String()
}

// renderError renders an error message.
func renderError(msg string) string {
	return errorStyle.Render(symbols.Error + " " + msg)
}

// renderSuccess renders a success message.
func renderSuccess(msg string) string {
	return successStyle.Render(symbols.Success + " " + msg)
}

// renderMuted renders muted/secondary text.
func renderMuted(msg string) string {
	return mutedStyle.Render(msg)
}

// horizontalRule renders a horizontal divider.
func horizontalRule(width int) string {
	return lipgloss.NewStyle().
		Foreground(lipgloss.Color(activePalette.Border)).
		Render(strings.Repeat("─", width))
}

// truncate shortens s to at most maxWidth display runes, adding an ellipsis
// when it has to cut. A maxWidth of zero or less means "never truncate"
// (AI.md PART 32: Massive terminals set TruncateAt to 0).
func truncate(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxWidth {
		return s
	}
	if maxWidth <= 3 {
		return string(r[:maxWidth])
	}
	return string(r[:maxWidth-3]) + "..."
}

// truncateMiddle shortens s by removing the middle, keeping both ends
// visible. Used for paths and URLs where the tail carries meaning.
func truncateMiddle(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxWidth {
		return s
	}
	if maxWidth <= 5 {
		return string(r[:maxWidth])
	}
	half := (maxWidth - 3) / 2
	return string(r[:half]) + "..." + string(r[len(r)-half:])
}

func formatCountry(country, iso string) string {
	if country == "" {
		return ""
	}
	if iso != "" {
		return country + " (" + iso + ")"
	}
	return country
}

func formatRegion(name, code string) string {
	if name == "" {
		return code
	}
	if code != "" {
		return name + " (" + code + ")"
	}
	return name
}

func formatASN(asn, org string) string {
	if asn == "" {
		return ""
	}
	if org != "" {
		return asn + " — " + org
	}
	return asn
}

func formatCoords(lat, lon float64) string {
	if lat == 0 && lon == 0 {
		return ""
	}
	return fmt.Sprintf("%.4f, %.4f", lat, lon)
}
