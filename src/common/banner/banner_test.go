package banner

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/apimgr/ipgaze/src/common/terminal"
)

func TestMicroBannerPrintsFirstStartTokenWithoutLabel(t *testing.T) {
	token := "adm_0123456789abcdef0123456789abcdef"
	b := Banner{Micro: "ipgaze https://example.test", MicroToken: token}
	got := render(b, 30, false, false)
	if !strings.HasSuffix(got, token+"\n") {
		t.Fatalf("micro banner token line = %q, want token alone at end", got)
	}
	if strings.Contains(got, "token:") || strings.Contains(got, "shown once") {
		t.Errorf("micro banner token contains the boxed-layout label: %q", got)
	}
}

func TestResponsiveBannerLayouts(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{{
			{Plain: "ipgaze: 1.2.3", Fancy: "🚀 ipgaze: 📦 1.2.3"},
			{Plain: "https://example.test", Fancy: "🌐 https://example.test"},
		}},
		Micro:      "ipgaze https://example.test",
		MicroToken: "adm_once",
	}
	for _, test := range []struct {
		name       string
		width      int
		plain      bool
		box        bool
		want       []string
		unwant     []string
		maxLineLen int
	}{
		{name: "plain", width: 100, plain: true, want: []string{"ipgaze: 1.2.3", "https://example.test"}, unwant: []string{"🚀", "🌐", "╭"}, maxLineLen: 100},
		{name: "boxed", width: 100, box: true, want: []string{"╭", "🚀 ipgaze: 📦 1.2.3", "🌐 https://example.test"}, maxLineLen: 100},
		{name: "lines", width: 70, want: []string{"🚀 ipgaze: 📦 1.2.3", "🌐 https://example.test"}, unwant: []string{"╭"}, maxLineLen: 70},
		{name: "small", width: 50, want: []string{"ipgaze: 1.2.3", "https://example.test"}, unwant: []string{"🚀", "🌐", "╭"}, maxLineLen: 50},
		{name: "micro", width: 30, want: []string{"ipgaze https://example.test", "adm_once"}, unwant: []string{"1.2.3", "╭"}, maxLineLen: 30},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := render(banner, test.width, test.plain, false)
			for _, value := range test.want {
				if !strings.Contains(got, value) {
					t.Errorf("layout omitted %q: %q", value, got)
				}
			}
			for _, value := range test.unwant {
				if strings.Contains(got, value) {
					t.Errorf("layout unexpectedly contains %q: %q", value, got)
				}
			}
			for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if width := lipgloss.Width(line); width > test.maxLineLen {
					t.Errorf("layout line width = %d, exceeds %d: %q", width, test.maxLineLen, line)
				}
			}
			if test.box && !strings.Contains(got, "╭") {
				t.Errorf("boxed layout has no box border: %q", got)
			}
			if test.name == "micro" && !strings.HasSuffix(got, "adm_once\n") {
				t.Errorf("micro layout token is not the final line: %q", got)
			}
		})
	}
}

func TestCurrentTerminalSizeUsesCachedDimensions(t *testing.T) {
	cacheMu.Lock()
	previous := cachedSize
	cachedSize = terminal.TerminalSize{Cols: 120, Rows: 40, Mode: terminal.SizeModeWide}
	cacheMu.Unlock()
	t.Cleanup(func() {
		cacheMu.Lock()
		cachedSize = previous
		cacheMu.Unlock()
	})

	if got := currentTerminalSize(); got != (terminal.TerminalSize{Cols: 120, Rows: 40, Mode: terminal.SizeModeWide}) {
		t.Errorf("currentTerminalSize() = %+v, want cached 120x40 dimensions", got)
	}
}

// ─────────────────────── cachedSize race safety ──────────────────────────────

// Concurrent reads and writes to cachedSize through cacheMu must not data-race.
// Run the test suite with -race to verify.
func TestCachedSize_ConcurrentAccess(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cacheMu.Lock()
			cachedSize.Cols = i * 10
			cacheMu.Unlock()

			cacheMu.RLock()
			_ = cachedSize.Cols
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
