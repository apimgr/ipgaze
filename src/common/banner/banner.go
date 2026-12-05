// Package banner renders the responsive startup banner for all ipgaze binaries.
// The banner adapts to terminal width using the breakpoints defined in
// src/common/terminal/size.go and respects NO_COLOR / TERM=dumb.
package banner

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/terminal"
	applog "github.com/apimgr/ipgaze/src/log"
)

// cacheMu guards CachedSize for concurrent read/write from WatchTerminalSize.
var cacheMu sync.RWMutex

// CachedSize holds the most recently detected terminal dimensions.
// It is updated by WatchTerminalSize (running in a goroutine) and can be
// read at any time without calling the OS. The zero value is safe: callers
// should fall back to terminal.GetTerminalSize() when Cols == 0.
var CachedSize terminal.TerminalSize

// BannerPrintConfig holds the values printed in the startup banner.
type BannerPrintConfig struct {
	AppName string
	Version string
	// AppMode is "production", "development", or "debug"
	AppMode string
	Debug   bool
	// URLs is the list of display URLs shown on the "Listening on" lines. Per
	// AI.md PART 12 startup step 20 these are always resolved {proto}://{fqdn}
	// URLs (e.g. ["https://example.com", "http://abc.onion"]) — never a raw
	// wildcard bind address such as 0.0.0.0 or [::].
	URLs []string
	// ColorFlag is "auto" or a truthy/falsey --color value.
	ColorFlag string
	// StartedAt is the time the server started. Zero value prints the current time.
	StartedAt time.Time
	// FirstStartToken is printed once, immediately after the banner.
	FirstStartToken string
}

// modeEmoji returns the emoji for the given app mode, or "" when emoji is
// disabled (respects NO_COLOR / TERM=dumb via display.EmojiEnabled).
func modeEmoji(mode string, emoji bool) string {
	if !emoji {
		return ""
	}
	switch mode {
	case "development", "dev", "debug":
		// Debug mode renders as development per AI.md PART 6 "Debug Mode":
		// everything not explicitly called out there is as Development Mode.
		return "🔧"
	default:
		return "🔒"
	}
}

// emojiPrefix returns s+" " when emoji is enabled, or "" otherwise, so
// callers can build emoji-prefixed labels without conditional formatting
// at every call site.
func emojiPrefix(s string, emoji bool) string {
	if !emoji {
		return ""
	}
	return s + " "
}

// formatStartedAt formats the startup time as "Mon Jan 2, 2006 at 15:04:05 MST".
func formatStartedAt(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Format("Mon Jan 2, 2006 at 15:04:05 MST")
}

// PrintStartupBanner prints the startup banner at the appropriate verbosity
// for the current terminal width. It respects NO_COLOR, TERM=dumb and config
// preferences via the shared display package.
func PrintStartupBanner(cfg BannerPrintConfig) {
	output := RenderStartupBanner(cfg)
	if cfg.FirstStartToken != "" {
		output += fmt.Sprintf("Admin token (shown once): %s\n", cfg.FirstStartToken)
	}
	applog.ConsoleMu.Lock()
	defer applog.ConsoleMu.Unlock()
	_, _ = os.Stdout.Write([]byte(output))
}

// RenderStartupBanner returns the complete banner in one string.
func RenderStartupBanner(cfg BannerPrintConfig) string {
	size := terminal.GetTerminalSize()
	color := display.ColorEnabled(cfg.ColorFlag)
	emoji := display.EmojiEnabled()

	switch {
	case size.Mode >= terminal.SizeModeStandard:
		return renderFull(cfg, size, color, emoji)
	case size.Mode >= terminal.SizeModeCompact:
		return renderCompact(cfg, color, emoji)
	case size.Mode >= terminal.SizeModeMinimal:
		return renderMinimal(cfg, emoji)
	default:
		return renderMicro(cfg)
	}
}

func renderFull(cfg BannerPrintConfig, size terminal.TerminalSize, color, emoji bool) string {
	var out strings.Builder
	width := size.Cols
	if width > 100 {
		width = 100
	}

	sep := strings.Repeat("─", width-2)
	modeIcon := modeEmoji(cfg.AppMode, emoji)
	header := fmt.Sprintf("%s%s · %s%s", emojiPrefix("🚀", emoji), strings.ToUpper(cfg.AppName), emojiPrefix("📦", emoji), cfg.Version)
	modeLine := fmt.Sprintf("%sRunning in mode: %s", emojiPrefix(modeIcon, emoji), cfg.AppMode)
	startedLine := fmt.Sprintf("%sServer started on %s", emojiPrefix("✅", emoji), formatStartedAt(cfg.StartedAt))

	if color {
		fmt.Fprintf(&out, "\033[34m╭%s╮\033[0m\n", sep)
		fmt.Fprintf(&out, "\033[34m│\033[0m \033[1;36m%-*s\033[0m \033[34m│\033[0m\n", width-4, header)
		fmt.Fprintf(&out, "\033[34m├%s┤\033[0m\n", sep)
		fmt.Fprintf(&out, "\033[34m│\033[0m \033[90m%-*s\033[0m \033[34m│\033[0m\n", width-4, modeLine)
		if len(cfg.URLs) > 0 {
			fmt.Fprintf(&out, "\033[34m├%s┤\033[0m\n", sep)
		}
		for _, u := range cfg.URLs {
			fmt.Fprintf(&out, "\033[34m│\033[0m \033[32m%-*s\033[0m \033[34m│\033[0m\n", width-4, emojiPrefix("📡", emoji)+"Listening on "+u)
		}
		if cfg.Debug {
			fmt.Fprintf(&out, "\033[34m├%s┤\033[0m\n", sep)
			fmt.Fprintf(&out, "\033[34m│\033[0m \033[33m%-*s\033[0m \033[34m│\033[0m\n", width-4, emojiPrefix("🐛", emoji)+"Debug: enabled")
		}
		fmt.Fprintf(&out, "\033[34m├%s┤\033[0m\n", sep)
		fmt.Fprintf(&out, "\033[34m│\033[0m \033[32m%-*s\033[0m \033[34m│\033[0m\n", width-4, startedLine)
		fmt.Fprintf(&out, "\033[34m╰%s╯\033[0m\n", sep)
	} else {
		fmt.Fprintf(&out, "╭%s╮\n", sep)
		fmt.Fprintf(&out, "│ %-*s │\n", width-4, header)
		fmt.Fprintf(&out, "├%s┤\n", sep)
		fmt.Fprintf(&out, "│ %-*s │\n", width-4, modeLine)
		if len(cfg.URLs) > 0 {
			fmt.Fprintf(&out, "├%s┤\n", sep)
		}
		for _, u := range cfg.URLs {
			fmt.Fprintf(&out, "│ %-*s │\n", width-4, emojiPrefix("📡", emoji)+"Listening on "+u)
		}
		if cfg.Debug {
			fmt.Fprintf(&out, "├%s┤\n", sep)
			fmt.Fprintf(&out, "│ %-*s │\n", width-4, emojiPrefix("🐛", emoji)+"Debug: enabled")
		}
		fmt.Fprintf(&out, "├%s┤\n", sep)
		fmt.Fprintf(&out, "│ %-*s │\n", width-4, startedLine)
		fmt.Fprintf(&out, "╰%s╯\n", sep)
	}
	return out.String()
}

func renderCompact(cfg BannerPrintConfig, color, emoji bool) string {
	var out strings.Builder
	modeIcon := modeEmoji(cfg.AppMode, emoji)
	rocket := emojiPrefix("🚀", emoji)
	pkg := emojiPrefix("📦", emoji)
	antenna := emojiPrefix("📡", emoji)
	check := emojiPrefix("✅", emoji)
	if color {
		fmt.Fprintf(&out, "\033[1;36m%s%s\033[0m %s\033[90m%s\033[0m  %s \033[90m%s\033[0m\n",
			rocket, strings.ToUpper(cfg.AppName), pkg, cfg.Version, modeIcon, cfg.AppMode)
		for _, u := range cfg.URLs {
			fmt.Fprintf(&out, "  \033[32m%sListening: %s\033[0m\n", antenna, u)
		}
		fmt.Fprintf(&out, "  \033[32m%sStarted: %s\033[0m\n", check, formatStartedAt(cfg.StartedAt))
	} else {
		fmt.Fprintf(&out, "%s%s %s%s  %s %s\n", rocket, strings.ToUpper(cfg.AppName), pkg, cfg.Version, modeIcon, cfg.AppMode)
		for _, u := range cfg.URLs {
			fmt.Fprintf(&out, "  %sListening: %s\n", antenna, u)
		}
		fmt.Fprintf(&out, "  %sStarted: %s\n", check, formatStartedAt(cfg.StartedAt))
	}
	return out.String()
}

func renderMinimal(cfg BannerPrintConfig, emoji bool) string {
	var out strings.Builder
	modeIcon := modeEmoji(cfg.AppMode, emoji)
	fmt.Fprintf(&out, "%s%s %s%s  %s %s\n", emojiPrefix("🚀", emoji), strings.ToUpper(cfg.AppName), emojiPrefix("📦", emoji), cfg.Version, modeIcon, cfg.AppMode)
	fmt.Fprintf(&out, "%sStarted: %s\n", emojiPrefix("✅", emoji), formatStartedAt(cfg.StartedAt))
	return out.String()
}

func renderMicro(cfg BannerPrintConfig) string {
	return fmt.Sprintf("%s %s\n", cfg.AppName, cfg.Version)
}

func printFull(cfg BannerPrintConfig, size terminal.TerminalSize, color, emoji bool) {
	fmt.Print(renderFull(cfg, size, color, emoji))
}

func printCompact(cfg BannerPrintConfig, color, emoji bool) {
	fmt.Print(renderCompact(cfg, color, emoji))
}

func printMinimal(cfg BannerPrintConfig, emoji bool) {
	fmt.Print(renderMinimal(cfg, emoji))
}

func printMicro(cfg BannerPrintConfig) {
	fmt.Print(renderMicro(cfg))
}
