package banner

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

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
