package tui

import (
	"image/color"

	"charm.land/lipgloss/v2"

	"github.com/apimgr/ipgaze/src/common/theme"
)

// TUIStyles holds lipgloss styles derived from a TerminalPalette (ANSI-safe
// — see AI.md PART 16 "CLI/TUI Color Mapping"; never the literal hex
// ThemePalette).
type TUIStyles struct {
	Base      lipgloss.Style
	Title     lipgloss.Style
	Highlight lipgloss.Style
	Label     lipgloss.Style
	Value     lipgloss.Style
	Selected  lipgloss.Style
	Error     lipgloss.Style
	Success   lipgloss.Style
	Warning   lipgloss.Style
	Muted     lipgloss.Style
	Border    lipgloss.Style
}

// StylesFromTerminalPalette builds TUIStyles from an ANSI-mapped
// TerminalPalette, per AI.md PART 32 "TUI styles from Palette".
func StylesFromTerminalPalette(p theme.TerminalPalette) TUIStyles {
	isDark := p.Foreground == theme.TerminalPaletteDark.Foreground
	lightDark := lipgloss.LightDark(isDark)
	colorFor := func(light, dark string) color.Color {
		return lightDark(lipgloss.Color(light), lipgloss.Color(dark))
	}
	return TUIStyles{
		Base: lipgloss.NewStyle().
			Foreground(colorFor(theme.TerminalPaletteLight.Foreground, theme.TerminalPaletteDark.Foreground)),
		Title: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorFor(theme.TerminalPaletteLight.Primary, theme.TerminalPaletteDark.Primary)).
			MarginBottom(1),
		Highlight: lipgloss.NewStyle().
			Bold(true).
			Foreground(colorFor(theme.TerminalPaletteLight.Primary, theme.TerminalPaletteDark.Primary)).
			Padding(0, 1),
		Label: lipgloss.NewStyle().
			Foreground(colorFor(theme.TerminalPaletteLight.Muted, theme.TerminalPaletteDark.Muted)).
			Width(16),
		Value: lipgloss.NewStyle().
			Foreground(colorFor(theme.TerminalPaletteLight.Foreground, theme.TerminalPaletteDark.Foreground)),
		Selected: lipgloss.NewStyle().Reverse(true),
		Error:    lipgloss.NewStyle().Foreground(colorFor(theme.TerminalPaletteLight.Error, theme.TerminalPaletteDark.Error)),
		Success:  lipgloss.NewStyle().Foreground(colorFor(theme.TerminalPaletteLight.Success, theme.TerminalPaletteDark.Success)),
		Warning:  lipgloss.NewStyle().Foreground(colorFor(theme.TerminalPaletteLight.Warning, theme.TerminalPaletteDark.Warning)),
		Muted: lipgloss.NewStyle().
			Foreground(colorFor(theme.TerminalPaletteLight.Muted, theme.TerminalPaletteDark.Muted)).
			Italic(true),
		Border: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorFor(theme.TerminalPaletteLight.Border, theme.TerminalPaletteDark.Border)).
			Padding(1, 2),
	}
}

// styles are the TUIStyles built from activePalette (detected once at
// package init — see theme.go's detectMode()).
var styles = CurrentTUIStyles(string(detectMode()))

// titleStyle is used for section headers.
var titleStyle = styles.Title

// ipStyle is used for the main IP address display.
var ipStyle = styles.Highlight

// labelStyle is for field labels in the info table.
var labelStyle = styles.Label

// valueStyle is for field values in the info table.
var valueStyle = styles.Value

// successStyle is for success indicators.
var successStyle = styles.Success

// errorStyle is for error indicators.
var errorStyle = styles.Error

// borderStyle is for bordered containers.
var borderStyle = styles.Border

// mutedStyle is for secondary/muted text.
var mutedStyle = styles.Muted

// selectedStyle highlights the row under the navigation cursor.
var selectedStyle = styles.Selected
