package banner

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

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
		{name: "plain", width: 100, plain: true, lines: 2, checks: []string{"ipgaze-cli: 1.2.3", "server: https://example.test"}, absent: []string{"🚀", "📡", "╭"}},
		{name: "small", width: 39, lines: 1, checks: []string{"ipgaze-cli https://example.test"}},
		{name: "medium", width: 50, lines: 2, checks: []string{"ipgaze-cli: 1.2.3", "server: https://example.test"}, absent: []string{"🚀", "📡", "╭"}},
		{name: "large", width: 70, lines: 2, checks: []string{"🚀 ipgaze-cli: 📦 1.2.3", "📡 server: https://example.test"}, absent: []string{"╭"}},
		{name: "x-large", width: 100, lines: 5, checks: []string{"╭", "🚀 ipgaze-cli: 📦 1.2.3", "📡 server: https://example.test"}},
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
