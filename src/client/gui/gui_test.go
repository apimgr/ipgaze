//go:build linux || darwin || windows

package gui

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/client/api"
	"github.com/apimgr/ipgaze/src/client/updater"
	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/gogpu/ui/core/button"
	"github.com/gogpu/ui/event"
	"github.com/gogpu/ui/widget"
)

type portCheckerFunc func(context.Context, uint64) (*api.PortCheckResponse, error)

func (fn portCheckerFunc) CheckPort(ctx context.Context, port uint64) (*api.PortCheckResponse, error) {
	return fn(ctx, port)
}

func TestGUIViewInventoryIncludesEveryInteractiveClientFeatureInHelpOrder(t *testing.T) {
	got := ViewInventory()
	want := []string{"lookup", "port-check", "owner-tokens", "update-check", "update-install"}
	if len(got) != len(want) {
		t.Fatalf("view inventory = %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("view inventory[%d] = %q, want %q", index, got[index], want[index])
		}
	}
}

func TestUpdateCheckMessageCoversAvailableCurrentOldAndErrorStates(t *testing.T) {
	tests := []struct {
		name   string
		result *updater.CheckResult
		err    error
		want   string
	}{
		{
			name:   "update available",
			result: &updater.CheckResult{Current: "1.0.0", Available: "1.1.0"},
			want:   i18n.TranslateFormat("en", "client.update_available", "current", "1.0.0", "available", "1.1.0"),
		},
		{
			name:   "current version below minimum",
			result: &updater.CheckResult{Current: "1.0.0", BelowMin: true, MinVersion: "1.1.0"},
			want:   i18n.TranslateFormat("en", "client.err_cli_too_old", "version", "1.1.0", "binary", "ipgaze-cli"),
		},
		{
			name:   "already current",
			result: &updater.CheckResult{Current: "1.1.0"},
			want:   i18n.Translate("en", "client.update_up_to_date"),
		},
		{
			name: "request error",
			err:  errors.New("network unavailable"),
			want: guiErrorMessage(errors.New("network unavailable")),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := updateCheckMessage("en", "ipgaze-cli", test.result, test.err); got != test.want {
				t.Errorf("updateCheckMessage() = %q, want %q", got, test.want)
			}
		})
	}
}

type testOverlayManager struct {
	widget  widget.Widget
	dismiss func()
}

func (m *testOverlayManager) PushOverlay(w widget.Widget, onDismiss func()) {
	m.widget = w
	m.dismiss = onDismiss
}

func (m *testOverlayManager) PopOverlay() {}

func (m *testOverlayManager) RemoveOverlay(widget.Widget) {
	m.widget = nil
	m.dismiss = nil
}

func TestSetupControlLabels(t *testing.T) {
	if got := defaultLabel("en", true); got != "[x] Set as default server" {
		t.Fatalf("defaultLabel(enabled) = %q", got)
	}
	if got := defaultLabel("en", false); got != "[ ] Set as default server" {
		t.Fatalf("defaultLabel(disabled) = %q", got)
	}
	if got := autostartLabel("en", true); got != "[x] Start automatically on login" {
		t.Fatalf("autostartLabel(enabled) = %q", got)
	}
	if got := autostartLabel("en", false); got != "[ ] Start automatically on login" {
		t.Fatalf("autostartLabel(disabled) = %q", got)
	}
}

func TestClientIdentityTitleIncludesBinaryVersionAndServer(t *testing.T) {
	identity, server, title := clientIdentityTitle("renamed-cli", "1.2.3", " https://api.example.test ", "en")
	if identity != "renamed-cli: 1.2.3" {
		t.Errorf("identity line = %q, want renamed binary and version", identity)
	}
	if server != "server: https://api.example.test" {
		t.Errorf("server line = %q, want trimmed server URL", server)
	}
	if title != identity+" — "+server {
		t.Errorf("window title = %q, want both identity lines", title)
	}
}

func TestNewLocalizedRequestSetsLanguageOnEveryProbe(t *testing.T) {
	for _, path := range []string{"/api/v1/server/healthz", "/api/v1/server/auth/check"} {
		req, err := newLocalizedRequest(http.MethodGet, "https://example.test"+path, "fr", "ipgaze-test/1", "secret")
		if err != nil {
			t.Fatalf("newLocalizedRequest(%q): %v", path, err)
		}
		if got := req.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("%s Accept-Language = %q, want fr", path, got)
		}
		if got := req.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("%s Authorization = %q, want supplied bearer", path, got)
		}
	}
}

func TestParsePortInput(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  uint64
		ok    bool
	}{
		{name: "minimum", value: "1", want: 1, ok: true},
		{name: "maximum", value: "65535", want: 65535, ok: true},
		{name: "trimmed", value: " 443 ", want: 443, ok: true},
		{name: "zero", value: "0"},
		{name: "too large", value: "65536"},
		{name: "fraction", value: "80.5"},
		{name: "text", value: "https"},
		{name: "empty", value: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := parsePortInput(test.value)
			if got != test.want || ok != test.ok {
				t.Errorf("parsePortInput(%q) = (%d, %v), want (%d, %v)", test.value, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestCheckPortRequestValidatesAndCallsAPIClient(t *testing.T) {
	var gotPort uint64
	checker := portCheckerFunc(func(_ context.Context, port uint64) (*api.PortCheckResponse, error) {
		gotPort = port
		return &api.PortCheckResponse{IP: "203.0.113.8", Port: port, Reachable: true}, nil
	})
	response, err := checkPortRequest(context.Background(), checker, " 8443 ")
	if err != nil {
		t.Fatalf("checkPortRequest(valid): %v", err)
	}
	if gotPort != 8443 || response == nil || response.Port != 8443 || !response.Reachable {
		t.Fatalf("checkPortRequest result = port %d, response %#v; want forwarded 8443 and reachable result", gotPort, response)
	}

	called := false
	invalidChecker := portCheckerFunc(func(context.Context, uint64) (*api.PortCheckResponse, error) {
		called = true
		return nil, errors.New("unexpected API call")
	})
	if _, err := checkPortRequest(context.Background(), invalidChecker, "65536"); err == nil {
		t.Fatal("checkPortRequest(invalid) succeeded, want range error")
	}
	if called {
		t.Fatal("invalid port reached the API client")
	}
}

func TestFormatPortResult(t *testing.T) {
	reachable := formatPortResult("en", &api.PortCheckResponse{IP: "203.0.113.8", Port: 443, Reachable: true})
	for _, want := range []string{"203.0.113.8", "443", "Reachable"} {
		if !strings.Contains(reachable, want) {
			t.Errorf("reachable result %q does not contain %q", reachable, want)
		}
	}
	unreachable := formatPortResult("en", &api.PortCheckResponse{IP: "203.0.113.8", Port: 443})
	if !strings.Contains(unreachable, "Not reachable") {
		t.Errorf("unreachable result = %q, want explicit not-reachable status", unreachable)
	}
}

func TestGUIErrorMessageUsesAPIMessageAndTransportFallback(t *testing.T) {
	apiErr := &api.APIError{
		StatusCode: http.StatusUnprocessableEntity,
		Body:       `{"ok":false,"message":"Port is outside the allowed range","error":"VALIDATION_FAILED"}`,
	}
	if got := guiErrorMessage(apiErr); got != "Port is outside the allowed range" {
		t.Fatalf("guiErrorMessage(APIError) = %q, want only the API message", got)
	}

	transportErr := errors.New("cannot connect to server: connection refused")
	if got := guiErrorMessage(transportErr); got != transportErr.Error() {
		t.Fatalf("guiErrorMessage(transport error) = %q, want %q", got, transportErr.Error())
	}
}

func TestGUIErrorDialogIsModalClosesOnEscapeAndRestoresFocus(t *testing.T) {
	ctx := widget.NewContext()
	manager := &testOverlayManager{}
	ctx.SetOverlayManager(manager)
	trigger := button.New()
	ctx.RequestFocus(trigger)

	d := showGUIErrorDialog(ctx, "en", "Port is outside the allowed range", trigger)
	if !d.IsOpen() {
		t.Fatal("error dialog is not open")
	}
	modal, ok := manager.widget.(interface{ Modal() bool })
	if !ok || !modal.Modal() {
		t.Fatal("error dialog overlay is not modal")
	}
	if manager.widget.Event(ctx, event.NewKeyEvent(event.KeyPress, event.KeyA, 'a', event.ModNone)) != true {
		t.Fatal("modal dialog did not consume keyboard input")
	}

	other := button.New()
	ctx.RequestFocus(other)
	if !manager.widget.Event(ctx, event.NewKeyEvent(event.KeyPress, event.KeyEscape, 0, event.ModNone)) {
		t.Fatal("Escape was not consumed by the dialog")
	}
	if d.IsOpen() {
		t.Fatal("Escape did not close the error dialog")
	}
	if ctx.FocusedWidget() != trigger {
		t.Fatal("closing the error dialog did not restore focus to its triggering control")
	}
}
