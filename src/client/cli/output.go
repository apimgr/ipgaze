// Package cli provides CLI output helpers with NO_COLOR support.
package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/terminal"
	"github.com/apimgr/ipgaze/src/common/theme"
)

// Output handles formatted terminal output with NO_COLOR support.
// Colors are applied via the ANSI-mapped TerminalPalette — never the
// literal hex ThemePalette (see AI.md PART 16 "CLI/TUI Color Mapping").
type Output struct {
	out       io.Writer
	err       io.Writer
	colors    bool
	colorsOut bool
	colorsErr bool
	lang      string
	palette   theme.TerminalPalette
	pager     string
}

// NewOutput creates an Output writer.
// colorMode is "auto" (default) or a truthy/falsey --color value. Color
// gating goes through display.ColorEnabled per AI.md PART 8.
func NewOutput(colorMode string, language ...string) *Output {
	lang := "en"
	if len(language) > 0 && i18n.IsSupported(language[0]) {
		lang = language[0]
	}
	return &Output{
		out:       os.Stdout,
		err:       os.Stderr,
		colors:    display.ColorEnabled(colorMode),
		colorsOut: display.ColorEnabledFor(colorMode, os.Stdout),
		colorsErr: display.ColorEnabledFor(colorMode, os.Stderr),
		lang:      lang,
		palette:   theme.TerminalPaletteFor(detectMode()),
		pager:     "auto",
	}
}

// SetPager configures long output paging to auto, always or never.
func (o *Output) SetPager(mode string) {
	switch mode {
	case "always", "never":
		o.pager = mode
	default:
		o.pager = "auto"
	}
}

// WriteLong writes output through less or more when paging is enabled.
func (o *Output) WriteLong(data []byte) error {
	if o.pager != "always" && (o.pager == "never" || !o.shouldPage(data)) {
		_, err := o.out.Write(data)
		return err
	}
	name, args, err := findPager()
	if err != nil {
		_, writeErr := o.out.Write(data)
		if o.pager == "auto" {
			return writeErr
		}
		return errors.Join(err, writeErr)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = o.out
	cmd.Stderr = o.err
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run output pager: %w", err)
	}
	return nil
}

func (o *Output) shouldPage(data []byte) bool {
	if o.out != os.Stdout || !display.DetectDisplayEnv().IsTerminal {
		return false
	}
	lines := strings.Count(string(data), "\n")
	return lines > terminal.GetTerminalSize().Rows
}

func findPager() (string, []string, error) {
	if path, err := exec.LookPath("less"); err == nil {
		return path, []string{"-FRX"}, nil
	}
	if path, err := exec.LookPath("more"); err == nil {
		return path, nil, nil
	}
	return "", nil, errors.New("no less or more pager is available")
}

// detectMode resolves dark vs. light for CLI ANSI output. Per AI.md PART 16
// "System Theme Detection" -> Terminal: "COLORFGBG env or fallback to dark".
// COLORFGBG is "fg;bg" (e.g. "15;0"); a light background (bg >= 7) selects
// the light palette, everything else (including no COLORFGBG at all)
// defaults to dark.
func detectMode() theme.Name {
	v := os.Getenv("COLORFGBG")
	if v == "" {
		return theme.NameDark
	}
	parts := strings.Split(v, ";")
	bg := parts[len(parts)-1]
	switch bg {
	case "7", "8", "9", "10", "11", "12", "13", "14", "15":
		return theme.NameLight
	default:
		return theme.NameDark
	}
}

// PrintSuccess prints a success message (palette-colored checkmark when
// color enabled). Plain "OK:" prefix when NO_COLOR is set or color is
// disabled.
func (o *Output) PrintSuccess(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if o.colorsOut {
		_, _ = fmt.Fprintf(o.out, "\033[38;5;%sm✓\033[0m %s\n", o.palette.Success, msg)
	} else {
		_, _ = fmt.Fprintf(o.out, "%s %s\n", i18n.Translate(o.lang, "client.prefix_ok"), msg)
	}
}

// PrintError prints an error message to stderr (palette-colored cross when
// color enabled). Plain "ERR:" prefix when NO_COLOR is set or color is
// disabled.
func (o *Output) PrintError(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if o.colorsErr {
		_, _ = fmt.Fprintf(o.err, "\033[38;5;%sm✗\033[0m %s\n", o.palette.Error, msg)
	} else {
		_, _ = fmt.Fprintf(o.err, "%s %s\n", i18n.Translate(o.lang, "client.prefix_error"), msg)
	}
}

// printWarning prints a warning message (palette-colored warning glyph when
// color enabled). Plain "WARN:" prefix when NO_COLOR is set or color is
// disabled.
func (o *Output) printWarning(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if o.colorsErr {
		_, _ = fmt.Fprintf(o.err, "\033[38;5;%sm⚠\033[0m %s\n", o.palette.Warning, msg)
	} else {
		_, _ = fmt.Fprintf(o.err, "%s %s\n", i18n.Translate(o.lang, "client.prefix_warning"), msg)
	}
}

// printInfo prints an informational message (palette-colored info glyph
// when color enabled). Plain "INFO:" prefix when NO_COLOR is set or color
// is disabled.
func (o *Output) printInfo(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if o.colorsOut {
		_, _ = fmt.Fprintf(o.out, "\033[38;5;%smℹ\033[0m %s\n", o.palette.Info, msg)
	} else {
		_, _ = fmt.Fprintf(o.out, "%s %s\n", i18n.Translate(o.lang, "client.prefix_info"), msg)
	}
}

// Print prints a plain message to stdout.
func (o *Output) Print(format string, args ...interface{}) {
	_, _ = fmt.Fprintf(o.out, format+"\n", args...)
}
