package banner

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/apimgr/ipgaze/src/common/terminal"
)

// makeSize builds a terminal.TerminalSize with the given cols/rows.
// The SizeMode is inferred from the same thresholds as terminal.GetTerminalSize().
func makeSize(cols, rows int) terminal.TerminalSize {
	var mode terminal.SizeMode
	switch {
	case cols < 40 || rows < 10:
		mode = terminal.SizeModeMicro
	case cols < 60 || rows < 16:
		mode = terminal.SizeModeMinimal
	case cols < 80 || rows < 24:
		mode = terminal.SizeModeCompact
	case cols < 120 || rows < 40:
		mode = terminal.SizeModeStandard
	case cols < 200 || rows < 60:
		mode = terminal.SizeModeWide
	case cols < 400 || rows < 80:
		mode = terminal.SizeModeUltrawide
	default:
		mode = terminal.SizeModeMassive
	}
	return terminal.TerminalSize{Cols: cols, Rows: rows, Mode: mode}
}

// captureStdout redirects os.Stdout for the duration of fn and returns whatever
// was written to it. This is safe for single-threaded test use only.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()

	fn()

	if err := w.Close(); err != nil {
		t.Errorf("close stdout pipe writer: %v", err)
	}

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Errorf("read captured stdout: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Errorf("close stdout pipe reader: %v", err)
	}
	return buf.String()
}

// minimalConfig returns a BannerPrintConfig suitable for basic tests.
func minimalConfig() BannerPrintConfig {
	return BannerPrintConfig{
		AppName:   "testapp",
		Version:   "1.2.3",
		AppMode:   "production",
		Debug:     false,
		URLs:      []string{"http://0.0.0.0:8080"},
		ColorFlag: "no",
	}
}

func TestPrintStartupBannerPlacesFirstStartTokenAfterBanner(t *testing.T) {
	cfg := minimalConfig()
	cfg.FirstStartToken = "adm_first-start-secret"
	out := captureStdout(t, func() { PrintStartupBanner(cfg) })
	want := "Admin token (shown once): " + cfg.FirstStartToken + "\n"
	if !strings.HasSuffix(out, want) || strings.Count(out, cfg.FirstStartToken) != 1 {
		t.Fatalf("token line is not once at the end of startup output: %q", out)
	}
}

func TestRenderClientStartupBannerLayouts(t *testing.T) {
	cfg := ClientBannerPrintConfig{
		BinaryName: "ipgaze-cli",
		Version:    "1.2.3",
		ServerURL:  "https://example.test",
	}
	tests := []struct {
		name   string
		width  int
		plain  bool
		lines  int
		checks []string
		absent []string
	}{
		{name: "plain", width: 100, plain: true, lines: 2, checks: []string{"ipgaze-cli · 1.2.3", "Server: https://example.test"}, absent: []string{"🚀", "📡", "╭"}},
		{name: "small", width: 39, lines: 1, checks: []string{"ipgaze-cli https://example.test"}},
		{name: "medium", width: 50, lines: 2, checks: []string{"ipgaze-cli · 1.2.3", "Server: https://example.test"}, absent: []string{"🚀", "📡", "╭"}},
		{name: "large", width: 70, lines: 2, checks: []string{"🚀 ipgaze-cli · 📦 1.2.3", "📡 Server: https://example.test"}, absent: []string{"╭"}},
		{name: "x-large", width: 100, lines: 5, checks: []string{"╭", "🚀 ipgaze-cli · 📦 1.2.3", "📡 Server: https://example.test"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(clientBanner(cfg), tt.width, tt.plain, false)
			if lines := strings.Count(got, "\n"); lines != tt.lines {
				t.Errorf("client banner has %d lines, want %d: %q", lines, tt.lines, got)
			}
			for _, want := range tt.checks {
				if !strings.Contains(got, want) {
					t.Errorf("client banner missing %q in %q", want, got)
				}
			}
			for _, unwanted := range tt.absent {
				if strings.Contains(got, unwanted) {
					t.Errorf("client banner unexpectedly contains %q in %q", unwanted, got)
				}
			}
		})
	}
}

func TestServerBannerGroupsRequiredLinesAndToken(t *testing.T) {
	started := time.Date(2026, time.December, 4, 18, 19, 15, 0, time.FixedZone("EST", -5*60*60))
	b := serverBanner(BannerPrintConfig{
		AppName:         "ipgaze",
		Version:         "1.2.3",
		AppMode:         "development",
		Debug:           true,
		URLs:            []string{"https://example.test"},
		TorURL:          "http://sample.onion",
		I2PURL:          "http://sample.b32.i2p",
		StartedAt:       started,
		FirstStartToken: "adm_once",
	})
	plain := render(b, 120, true, false)
	for _, expected := range []string{
		"ipgaze · 1.2.3",
		"Running in mode: development [debugging]",
		"Tor: http://sample.onion",
		"I2P: http://sample.b32.i2p",
		"Listening on https://example.test",
		"Server started on December 04, 2026 at 18:19:15 EST",
		"Admin token (shown once): adm_once",
	} {
		if !strings.Contains(plain, expected) {
			t.Errorf("plain banner missing %q: %q", expected, plain)
		}
	}
	if strings.Contains(plain, "Debug: enabled") || strings.Contains(plain, "📡") {
		t.Errorf("plain banner contains forbidden decoration or a separate debug line: %q", plain)
	}
	if !strings.HasSuffix(plain, "Admin token (shown once): adm_once\n") {
		t.Errorf("first-start token is not after the complete banner: %q", plain)
	}
}

func TestClientMicroBannerWrapsLongURLWithoutOverflow(t *testing.T) {
	cfg := ClientBannerPrintConfig{
		BinaryName: "ipgaze-cli",
		Version:    "1.2.3",
		ServerURL:  "https://example.test/a/long/path",
	}
	got := render(clientBanner(cfg), 20, false, false)
	if !strings.HasPrefix(got, "ipgaze-cli\nhttps://") {
		t.Fatalf("long micro banner did not put the URL after the binary name: %q", got)
	}
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if len(line) > 20 {
			t.Errorf("micro banner line is wider than 20 columns (%d): %q", len(line), line)
		}
	}
}

func TestPlainBannerAllowsExplicitANSIColorWithoutDecoration(t *testing.T) {
	b := clientBanner(ClientBannerPrintConfig{
		BinaryName: "ipgaze-cli",
		Version:    "1.2.3",
		ServerURL:  "https://example.test",
	})
	got := render(b, 100, true, true)
	if !strings.Contains(got, "\033[32m") {
		t.Fatalf("explicit color did not color plain banner lines: %q", got)
	}
	for _, forbidden := range []string{"🚀", "📡", "╭"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("plain colored banner contains %q: %q", forbidden, got)
		}
	}
}

// ─────────────────────── printMicro ──────────────────────────────────────────

// printMicro must show the app name and first URL — it is the smallest mode.
func TestPrintMicro_ContainsNameAndFirstURL(t *testing.T) {
	cfg := minimalConfig()
	out := captureStdout(t, func() { printMicro(cfg) })
	if !strings.Contains(out, "testapp") {
		t.Errorf("printMicro: AppName missing from output:\n%s", out)
	}
	if !strings.Contains(out, "http://0.0.0.0:8080") {
		t.Errorf("printMicro: first URL missing from output:\n%s", out)
	}
}

// ─────────────────────── printMinimal ────────────────────────────────────────

// printMinimal must include AppName, Version, and AppMode.
func TestPrintMinimal_ContainsNameVersionMode(t *testing.T) {
	cfg := minimalConfig()
	out := captureStdout(t, func() { printMinimal(cfg, true) })
	if !strings.Contains(strings.ToLower(out), "testapp") {
		t.Errorf("printMinimal: AppName missing:\n%s", out)
	}
	if !strings.Contains(out, "1.2.3") {
		t.Errorf("printMinimal: Version missing:\n%s", out)
	}
	if !strings.Contains(out, "production") {
		t.Errorf("printMinimal: AppMode missing:\n%s", out)
	}
}

// emoji=false must suppress all emoji characters (NO_COLOR / TERM=dumb path)
// while still including AppName, Version, and AppMode text.
func TestPrintMinimal_EmojiDisabled_NoEmoji(t *testing.T) {
	cfg := minimalConfig()
	out := captureStdout(t, func() { printMinimal(cfg, false) })
	for _, e := range []string{"🚀", "📦", "🔧", "🔒", "✅"} {
		if strings.Contains(out, e) {
			t.Errorf("printMinimal emoji=false: unexpected %q in output:\n%s", e, out)
		}
	}
	if !strings.Contains(strings.ToLower(out), "testapp") {
		t.Errorf("printMinimal emoji=false: AppName missing:\n%s", out)
	}
}

// ─────────────────────── printCompact ────────────────────────────────────────

// printCompact without color must print name, version, mode, and the URL.
func TestPrintCompact_NoColor_ContainsAllFields(t *testing.T) {
	cfg := minimalConfig()
	out := captureStdout(t, func() { printCompact(cfg, false, true) })
	if !strings.Contains(strings.ToLower(out), "testapp") {
		t.Errorf("printCompact no-color: AppName missing:\n%s", out)
	}
	if !strings.Contains(out, "1.2.3") {
		t.Errorf("printCompact no-color: Version missing:\n%s", out)
	}
	if !strings.Contains(out, "production") {
		t.Errorf("printCompact no-color: AppMode missing:\n%s", out)
	}
	if !strings.Contains(out, "http://0.0.0.0:8080") {
		t.Errorf("printCompact no-color: URL missing:\n%s", out)
	}
}

// printCompact with color must still contain readable text (despite ANSI codes).
func TestPrintCompact_WithColor_ContainsAppName(t *testing.T) {
	cfg := minimalConfig()
	out := captureStdout(t, func() { printCompact(cfg, true, true) })
	if !strings.Contains(strings.ToLower(out), "testapp") {
		t.Errorf("printCompact color: AppName missing:\n%s", out)
	}
	if !strings.Contains(out, "http://0.0.0.0:8080") {
		t.Errorf("printCompact color: URL missing:\n%s", out)
	}
}

// printCompact must list all provided URLs.
func TestPrintCompact_MultipleURLs(t *testing.T) {
	cfg := minimalConfig()
	cfg.URLs = []string{"http://0.0.0.0:8080", "http://abc.onion"}
	out := captureStdout(t, func() { printCompact(cfg, false, true) })
	for _, u := range cfg.URLs {
		if !strings.Contains(out, u) {
			t.Errorf("printCompact multi-URL: %q missing from output:\n%s", u, out)
		}
	}
}

// ─────────────────────── printFull ───────────────────────────────────────────

// printFull without color must not emit ANSI escape codes.
func TestPrintFull_NoColor_NoANSI(t *testing.T) {
	cfg := minimalConfig()
	size := makeSize(80, 24)
	out := captureStdout(t, func() { printFull(cfg, size, false, true) })
	if strings.Contains(out, "\033[") {
		t.Errorf("printFull no-color: unexpected ANSI escape sequences in output:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "testapp") {
		t.Errorf("printFull no-color: AppName missing:\n%s", out)
	}
	if !strings.Contains(out, "1.2.3") {
		t.Errorf("printFull no-color: Version missing:\n%s", out)
	}
}

// printFull with color must include ANSI escape sequences.
func TestPrintFull_WithColor_ContainsANSI(t *testing.T) {
	cfg := minimalConfig()
	size := makeSize(80, 24)
	out := captureStdout(t, func() { printFull(cfg, size, true, true) })
	if !strings.Contains(out, "\033[") {
		t.Errorf("printFull with-color: expected ANSI escape sequences, got:\n%s", out)
	}
}

// printFull includes debugging in the mode line when Debug=true.
func TestPrintFull_DebugModeInline(t *testing.T) {
	cfg := minimalConfig()
	cfg.Debug = true
	size := makeSize(80, 24)
	out := captureStdout(t, func() { printFull(cfg, size, false, true) })
	if !strings.Contains(out, "[debugging]") || strings.Contains(out, "Debug: enabled") {
		t.Errorf("printFull must include debugging inline without a separate line:\n%s", out)
	}
}

// printFull must NOT include "Debug: enabled" when Debug=false.
func TestPrintFull_NoDebugLine_WhenDebugFalse(t *testing.T) {
	cfg := minimalConfig()
	cfg.Debug = false
	size := makeSize(80, 24)
	out := captureStdout(t, func() { printFull(cfg, size, false, true) })
	if strings.Contains(out, "Debug: enabled") {
		t.Errorf("printFull debug=false: unexpected 'Debug: enabled' in output:\n%s", out)
	}
}

// printFull must print every URL in cfg.URLs.
func TestPrintFull_MultipleURLs(t *testing.T) {
	cfg := minimalConfig()
	cfg.URLs = []string{"http://0.0.0.0:8080", "http://example.onion"}
	size := makeSize(80, 24)
	out := captureStdout(t, func() { printFull(cfg, size, false, true) })
	for _, u := range cfg.URLs {
		if !strings.Contains(out, u) {
			t.Errorf("printFull multiple URLs: %q missing from output:\n%s", u, out)
		}
	}
}

// printFull with cols > 100 must cap the effective width at 100 so no single
// printed line exceeds 100 visible characters (box borders included).
// Measurement uses rune count, not byte count — box-drawing chars (─ │ ┌ ┐ └ ┘)
// are 3 bytes each in UTF-8 but count as one visual column.
func TestPrintFull_WidthCappedAt100(t *testing.T) {
	cfg := minimalConfig()
	size := makeSize(200, 50)
	out := captureStdout(t, func() { printFull(cfg, size, false, true) })
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if w := utf8.RuneCountInString(line); w > 100 {
			t.Errorf("printFull cap-at-100: line too wide (%d runes): %q", w, line)
		}
	}
}

// printFull with no URLs must not panic.
func TestPrintFull_NoURLs_NoPanic(t *testing.T) {
	cfg := minimalConfig()
	cfg.URLs = nil
	size := makeSize(80, 24)
	captureStdout(t, func() { printFull(cfg, size, false, true) })
}

// ─────────────────────── CachedSize race safety ──────────────────────────────

// Concurrent reads and writes to CachedSize through cacheMu must not data-race.
// Run the test suite with -race to verify.
func TestCachedSize_ConcurrentAccess(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cacheMu.Lock()
			CachedSize.Cols = i * 10
			cacheMu.Unlock()

			cacheMu.RLock()
			_ = CachedSize.Cols
			cacheMu.RUnlock()
		}(i)
	}
	wg.Wait()
}

// ─────────────────────── WatchTerminalSize ────────────────────────────────────

// WatchTerminalSize must return promptly when the context is cancelled.
func TestWatchTerminalSize_ExitsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		WatchTerminalSize(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("WatchTerminalSize: did not exit after context cancellation within 2s")
	}
}
