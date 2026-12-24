package tui

import (
	"github.com/apimgr/ipgaze/src/client/setup"
	"github.com/apimgr/ipgaze/src/common/display"
)

// TUISymbolSet holds the symbols used by interactive terminal output.
type TUISymbolSet struct {
	Success string
	Error   string
	Warning string
	Info    string
	Arrow   string
	Check   string
	Cross   string
	Bullet  string
	Spinner []string
}

// TUISymbols is the Unicode symbol catalog for terminals that support UTF-8.
var TUISymbols = TUISymbolSet{
	Success: "✓",
	Error:   "✗",
	Warning: "⚠",
	Info:    "ℹ",
	Arrow:   "→",
	Check:   "☑",
	Cross:   "☒",
	Bullet:  "•",
	Spinner: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
}

// TUISymbolsASCII is the fallback symbol catalog for terminals without UTF-8.
var TUISymbolsASCII = TUISymbolSet{
	Success: "[OK]",
	Error:   "[ERR]",
	Warning: "[WARN]",
	Info:    "[INFO]",
	Arrow:   "->",
	Check:   "[x]",
	Cross:   "[ ]",
	Bullet:  "*",
	Spinner: []string{"|", "/", "-", "\\"},
}

var symbols = GetTUISymbols(display.DetectDisplayEnv()).(TUISymbolSet)

// GetTUISymbols returns the Unicode catalog only when configuration and the
// current terminal both permit UTF-8 output.
func GetTUISymbols(env display.DisplayEnv) interface{} {
	return getTUISymbols(env, setup.ConfiguredTUIUnicode())
}

func getTUISymbols(env display.DisplayEnv, unicodeEnabled bool) TUISymbolSet {
	env.UnicodeEnabled = unicodeEnabled
	if env.SupportsUnicode() {
		return TUISymbols
	}
	return TUISymbolsASCII
}
