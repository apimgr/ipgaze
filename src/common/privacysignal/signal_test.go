package privacysignal

import (
	"net/http/httptest"
	"testing"
)

func TestDetectPrivacySignal(t *testing.T) {
	for _, tt := range []struct {
		name     string
		gpc      string
		dnt      string
		honorGPC bool
		honorDNT bool
		want     Signal
	}{
		{name: "gpc default honored", gpc: "1", honorGPC: true, want: GPC},
		{name: "gpc operator override ignored", gpc: "1"},
		{name: "dnt opt-in", dnt: "1", honorDNT: true, want: DNT},
		{name: "dnt default ignored", dnt: "1"},
		{name: "other gpc value ignored", gpc: "0"},
		{name: "gpc takes precedence", gpc: "1", dnt: "1", honorGPC: true, honorDNT: true, want: GPC},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			if tt.gpc != "" {
				r.Header.Set("Sec-GPC", tt.gpc)
			}
			if tt.dnt != "" {
				r.Header.Set("DNT", tt.dnt)
			}
			if got := DetectPrivacySignal(r, tt.honorGPC, tt.honorDNT); got != tt.want {
				t.Fatalf("DetectPrivacySignal() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSignalContextOptOut(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if OptedOut(r) {
		t.Fatal("request without a signal is opted out")
	}
	r = WithSignal(r, GPC)
	if !OptedOut(r) || FromRequest(r) != GPC {
		t.Fatal("request signal was not retained in context")
	}
}
