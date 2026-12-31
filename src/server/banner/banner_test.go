package banner

import (
	"errors"
	"io"
	"strings"
	"testing"

	common "github.com/apimgr/ipgaze/src/common/banner"
)

type startupBannerWriter struct {
	err error
	n   int
}

func (writer startupBannerWriter) Write(data []byte) (int, error) {
	return writer.n, writer.err
}

func TestWriteStartupConsoleReturnsOutputErrors(t *testing.T) {
	wantErr := errors.New("console unavailable")
	if err := writeStartupConsole(startupBannerWriter{err: wantErr}, "startup\n"); !errors.Is(err, wantErr) {
		t.Fatalf("writeStartupConsole() error = %v, want %v", err, wantErr)
	}
	if err := writeStartupConsole(startupBannerWriter{n: 2}, "startup\n"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeStartupConsole() short-write error = %v, want %v", err, io.ErrShortWrite)
	}
}

func TestServerBannerUsesRequiredLineOrderAndOneGroup(t *testing.T) {
	banner := serverBanner(ServerBannerInfo{
		AppName:         "ipgaze",
		Version:         "1.2.3",
		AppMode:         "development [debugging]",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		URLs:            []string{"http://example.test:8080/base", "https://example.test:8443/base"},
		OnionURL:        "http://example.onion",
		I2PURL:          "http://example.b32.i2p",
		AdminToken:      "adm_once",
		RunUser:         "ipgaze",
		RunGroup:        "service",
		GlobalIP:        "192.0.2.10",
		GlobalIPv6:      "2001:db8::10",
		ListenerPorts:   []string{"8080", "8443"},
		Lang:            "en",
	})
	if len(banner.Groups) != 1 {
		t.Fatalf("server banner has %d groups, want one", len(banner.Groups))
	}
	for _, line := range banner.Groups[0] {
		if strings.Contains(line.Icon+line.Fancy, "👤") || strings.Contains(line.Icon+line.Fancy, "🔑") {
			t.Errorf("server banner uses an icon outside the AI.md set: %+v", line)
		}
	}
	plain := common.Render(banner)
	want := []string{
		"ipgaze: 1.2.3",
		"mode: development [debugging]",
		"running as: ipgaze service",
		"listening on: 192.0.2.10:8080",
		"listening on: [2001:db8::10]:8080",
		"listening on: 192.0.2.10:8443",
		"listening on: [2001:db8::10]:8443",
		"http://example.onion",
		"http://example.b32.i2p",
		"http://example.test:8080/base",
		"https://example.test:8443/base",
		"token: adm_once (shown once)",
		"started on December 04, 2026 at 18:19:15 EST",
	}
	previous := -1
	for _, line := range want {
		index := strings.Index(plain, line)
		if index <= previous {
			t.Errorf("banner line %q is missing or out of order in %q", line, plain)
		}
		previous = index
	}
	if strings.Contains(plain, "\n\n") {
		t.Errorf("server banner has an inner divider: %q", plain)
	}
}

func TestServerBannerModeIconReflectsDebugState(t *testing.T) {
	for _, test := range []struct {
		mode string
		icon string
	}{
		{mode: "production", icon: "🔒"},
		{mode: "development", icon: "🔧"},
		{mode: "debug", icon: "🐛"},
		{mode: "development [debugging]", icon: "🐛"},
	} {
		banner := serverBanner(ServerBannerInfo{AppMode: test.mode})
		if got := banner.Groups[0][1].Fancy; !strings.HasPrefix(got, test.icon+" ") {
			t.Errorf("mode %q banner line = %q, want icon %q", test.mode, got, test.icon)
		}
	}
}

func TestServerBannerOmitsUnknownPublicAddressesAndSMTP(t *testing.T) {
	plain := common.Render(serverBanner(ServerBannerInfo{
		AppName:         "ipgaze",
		Version:         "1.2.3",
		AppMode:         "production",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		RunUser:         "ipgaze",
		GlobalIP:        "",
		GlobalIPv6:      "",
		Lang:            "en",
	}))
	if strings.Contains(plain, "listening on:") || strings.Contains(plain, "smtp:") {
		t.Errorf("banner includes unavailable listener information: %q", plain)
	}
}
