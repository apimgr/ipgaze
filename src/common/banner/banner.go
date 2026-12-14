// Package banner renders the responsive startup banner for all ipgaze binaries.
// The banner adapts to terminal width using the breakpoints defined in
// src/common/terminal/size.go and respects NO_COLOR / TERM=dumb.
package banner

import (
	"os"
	"strings"
	"sync"

	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/terminal"
	applog "github.com/apimgr/ipgaze/src/log"
	"github.com/charmbracelet/lipgloss"
)

// cacheMu guards CachedSize for concurrent read/write from WatchTerminalSize.
var cacheMu sync.RWMutex

// CachedSize holds the most recently detected terminal dimensions.
// It is updated by WatchTerminalSize (running in a goroutine) and can be
// read at any time without calling the OS. The zero value is safe: callers
// should fall back to terminal.GetTerminalSize() when Cols == 0.
var CachedSize terminal.TerminalSize

// ClientBannerPrintConfig holds the identity shown when an interactive client starts.
type ClientBannerPrintConfig struct {
	BinaryName string
	Version    string
	ServerURL  string
	ColorFlag  string
	Lang       string
}

// Line describes one plain and decorated banner line.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

// Banner stores ordered line groups and an optional small-terminal line.
type Banner struct {
	Groups     [][]Line
	Micro      string
	MicroToken string
	ColorFlag  string
}

// Render builds a banner as a single string using the current terminal width.
func Render(b Banner) string {
	size := terminal.GetTerminalSize()
	env := display.DetectDisplayEnv()
	emoji := display.EmojiEnabled()
	plain := !env.IsTerminal || os.Getenv("NO_COLOR") != "" || env.TerminalType == "dumb" || !emoji
	return render(b, size.Cols, plain, display.ColorEnabled(b.ColorFlag))
}

// Print writes a complete banner once while holding the shared console lock.
func Print(b Banner) {
	output := Render(b)
	applog.ConsoleMu.Lock()
	defer applog.ConsoleMu.Unlock()
	_, _ = os.Stdout.Write([]byte(output))
}

func render(b Banner, width int, plain, color bool) string {
	var out strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				text := line.Plain
				if fancy {
					text = line.fancy()
				}
				writeWrappedText(&out, text, width, color)
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		if lipgloss.Width(b.Micro) <= width {
			writeWrappedText(&out, b.Micro, width, color)
		} else if split := strings.LastIndexByte(b.Micro, ' '); split > 0 {
			writeWrappedText(&out, b.Micro[:split], width, color)
			writeWrappedText(&out, b.Micro[split+1:], width, color)
		} else {
			writeWrappedText(&out, b.Micro, width, color)
		}
		if b.MicroToken != "" {
			out.WriteString(b.MicroToken + "\n")
		}
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width, color); ok {
			out.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	return out.String()
}

func writeWrappedText(out *strings.Builder, value string, width int, color bool) {
	wrapped := wrapBannerLine(value, width)
	if !color {
		out.WriteString(wrapped)
		return
	}
	for _, line := range strings.SplitAfter(wrapped, "\n") {
		if line == "" {
			continue
		}
		out.WriteString("\033[32m" + strings.TrimSuffix(line, "\n") + "\033[0m\n")
	}
}

func renderBox(groups [][]Line, width int, color bool) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	writeBorder := func(text string) {
		if color {
			text = "\033[34m" + text + "\033[0m"
		}
		out.WriteString(text + "\n")
	}
	writeBorder("╭" + bar + "╮")
	for groupIndex, group := range groups {
		if groupIndex > 0 {
			writeBorder("├" + bar + "┤")
		}
		for _, line := range group {
			text := line.fancy()
			writeBorder("│  " + text + strings.Repeat(" ", inner-lipgloss.Width(text)) + "  │")
		}
	}
	writeBorder("╰" + bar + "╯")
	return out.String(), true
}

// PrintClientStartupBanner prints the interactive client's identity through
// the shared responsive banner renderer.
func PrintClientStartupBanner(cfg ClientBannerPrintConfig) {
	output := RenderClientStartupBanner(cfg)
	applog.ConsoleMu.Lock()
	defer applog.ConsoleMu.Unlock()
	_, _ = os.Stdout.Write([]byte(output))
}

// RenderClientStartupBanner returns the responsive client startup banner.
func RenderClientStartupBanner(cfg ClientBannerPrintConfig) string {
	return Render(clientBanner(cfg))
}

// ClientIdentityLines returns the client banner's identity and server lines.
func ClientIdentityLines(cfg ClientBannerPrintConfig, icons bool) (string, string) {
	name := strings.TrimSpace(cfg.BinaryName)
	if name == "" {
		name = "ipgaze-cli"
	}
	serverLabel := i18n.Translate(cfg.Lang, "client.version_server_label")
	if serverLabel == "client.version_server_label" {
		serverLabel = "Server"
	}
	identity := name + ": " + cfg.Version
	server := strings.ToLower(serverLabel) + ": " + cfg.ServerURL
	if icons {
		identity = "🚀 " + name + ": 📦 " + cfg.Version
		server = "📡 " + server
	}
	return identity, server
}

func clientBanner(cfg ClientBannerPrintConfig) Banner {
	name := strings.TrimSpace(cfg.BinaryName)
	if name == "" {
		name = "ipgaze-cli"
	}
	identity, server := ClientIdentityLines(cfg, false)
	fancyIdentity, fancyServer := ClientIdentityLines(cfg, true)
	return Banner{
		Groups: [][]Line{
			{{Plain: identity, Fancy: fancyIdentity}},
			{{Plain: server, Fancy: fancyServer}},
		},
		Micro:     name + " " + cfg.ServerURL,
		ColorFlag: cfg.ColorFlag,
	}
}

func wrapBannerLine(value string, width int) string {
	if width < 1 {
		return value + "\n"
	}
	var out strings.Builder
	line := ""
	for _, r := range value {
		candidate := line + string(r)
		if line != "" && lipgloss.Width(candidate) > width {
			out.WriteString(line + "\n")
			line = string(r)
			continue
		}
		line = candidate
	}
	if line != "" {
		out.WriteString(line + "\n")
	}
	return out.String()
}
