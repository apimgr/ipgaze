package tui

import (
	"reflect"
	"testing"

	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/theme"
)

func TestCurrentTUIStylesSelectsTerminalPalette(t *testing.T) {
	cases := []struct {
		name string
		want TUIStyles
	}{
		{name: "light", want: StylesFromTerminalPalette(theme.TerminalPaletteLight)},
		{name: "dark", want: StylesFromTerminalPalette(theme.TerminalPaletteDark)},
		{name: "system", want: StylesFromTerminalPalette(theme.TerminalPaletteDark)},
		{name: "unknown", want: StylesFromTerminalPalette(theme.TerminalPaletteDark)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CurrentTUIStyles(tc.name); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("CurrentTUIStyles(%q) did not return the expected palette styles", tc.name)
			}
		})
	}
}

func TestGetTUISymbolsUsesConfiguredTerminalSupport(t *testing.T) {
	env := display.DisplayEnv{IsTerminal: true, TerminalType: "xterm"}
	if got := getTUISymbols(env, false); !reflect.DeepEqual(got, TUISymbolsASCII) {
		t.Fatal("disabled Unicode preference did not select the ASCII symbols")
	}
	env.IsTerminal = false
	if got := getTUISymbols(env, true); !reflect.DeepEqual(got, TUISymbolsASCII) {
		t.Fatal("non-terminal output did not select the ASCII symbols")
	}
}
