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
	URLs        []string
	TorURL      string
	I2PURL      string
	SMTPAddress string
	Lang        string
	// ColorFlag is "auto" or a truthy/falsey --color value.
	ColorFlag string
	// StartedAt is the time the server started. Zero value prints the current time.
	StartedAt time.Time
	// FirstStartToken is printed once, immediately after the banner.
	FirstStartToken string
}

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

// Banner stores ordered line groups, a small-terminal line, and post-banner lines.
type Banner struct {
	Groups    [][]Line
	Micro     string
	After     []string
	ColorFlag string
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
	for _, line := range b.After {
		out.WriteString(line + "\n")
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

// formatStartedAt formats the startup time in the server's timezone.
func formatStartedAt(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Format("January 02, 2006 at 15:04:05 MST")
}

// PrintStartupBanner prints the startup banner at the appropriate verbosity
// for the current terminal width. It respects NO_COLOR, TERM=dumb and config
// preferences via the shared display package.
func PrintStartupBanner(cfg BannerPrintConfig) {
	output := RenderStartupBanner(cfg)
	applog.ConsoleMu.Lock()
	defer applog.ConsoleMu.Unlock()
	_, _ = os.Stdout.Write([]byte(output))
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
	identity := name + " · " + cfg.Version
	server := serverLabel + ": " + cfg.ServerURL
	if icons {
		identity = "🚀 " + name + " · 📦 " + cfg.Version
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

// RenderStartupBanner returns the complete banner in one string.
func RenderStartupBanner(cfg BannerPrintConfig) string {
	return Render(serverBanner(cfg))
}

func serverBanner(cfg BannerPrintConfig) Banner {
	appName := strings.TrimSpace(cfg.AppName)
	mode := strings.TrimSpace(cfg.AppMode)
	if mode == "" {
		mode = "production"
	}
	if mode == "debug" {
		mode = "development"
	}
	modeLine := i18n.Translate(cfg.Lang, "cli.running_in_mode_label") + ": " + mode
	if cfg.Debug && !strings.Contains(modeLine, "[debugging]") {
		modeLine += " [debugging]"
	}
	modeIcon := "🔒"
	if mode == "development" || mode == "debug" || mode == "dev" {
		modeIcon = "🔧"
	}
	groups := [][]Line{
		{{Plain: appName + " · " + cfg.Version, Fancy: "🚀 " + appName + " · 📦 " + cfg.Version}},
		{{Plain: modeLine, Fancy: modeIcon + " " + modeLine}},
	}
	var overlays []Line
	if cfg.TorURL != "" {
		overlays = append(overlays, bannerLine(cfg.Lang, "onion", "🧅", "Tor: "+cfg.TorURL))
	}
	if cfg.I2PURL != "" {
		overlays = append(overlays, bannerLine(cfg.Lang, "i2p", "🔗", "I2P: "+cfg.I2PURL))
	}
	if cfg.SMTPAddress != "" {
		overlays = append(overlays, bannerLine(cfg.Lang, "smtp", "📧", "SMTP: "+cfg.SMTPAddress))
	}
	if len(overlays) > 0 {
		groups = append(groups, overlays)
	}
	var tail []Line
	for _, url := range cfg.URLs {
		tail = append(tail, bannerLine(cfg.Lang, "listening", "📡", "Listening on "+url))
	}
	tail = append(tail, bannerLine(cfg.Lang, "started", "✅", "Server started on "+formatStartedAt(cfg.StartedAt)))
	groups = append(groups, tail)
	micro := appName
	if len(cfg.URLs) > 0 {
		micro += " " + cfg.URLs[0]
	}
	result := Banner{Groups: groups, Micro: micro, ColorFlag: cfg.ColorFlag}
	if cfg.FirstStartToken != "" {
		label := i18n.Translate(cfg.Lang, "cli.banner_admin_token_label")
		result.After = append(result.After, label+": "+cfg.FirstStartToken)
	}
	return result
}

func bannerLine(lang, labelKey, icon, fallback string) Line {
	label := i18n.Translate(lang, "cli.banner_"+labelKey+"_label")
	if label == "cli.banner_"+labelKey+"_label" {
		return Line{Icon: icon, Plain: fallback}
	}
	value := strings.TrimPrefix(fallback, map[string]string{
		"onion":     "Tor: ",
		"i2p":       "I2P: ",
		"smtp":      "SMTP: ",
		"listening": "Listening on ",
		"started":   "Server started on ",
	}[labelKey])
	separator := ": "
	if labelKey == "listening" || labelKey == "started" {
		separator = " "
	}
	return Line{Icon: icon, Plain: label + separator + value}
}

func renderFull(cfg BannerPrintConfig, size terminal.TerminalSize, color, emoji bool) string {
	return render(serverBanner(cfg), size.Cols, !emoji, color)
}

func renderCompact(cfg BannerPrintConfig, color, emoji bool) string {
	return render(serverBanner(cfg), 60, !emoji, color)
}

func renderMinimal(cfg BannerPrintConfig, emoji bool) string {
	return render(serverBanner(cfg), 50, !emoji, display.ColorEnabled("auto"))
}

func renderMicro(cfg BannerPrintConfig) string {
	return render(serverBanner(cfg), 39, true, false)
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
