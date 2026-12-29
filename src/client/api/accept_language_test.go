package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestAPIClientAlwaysSendsAcceptLanguage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lang     string
		passLang bool
		want     string
	}{
		{name: "default", want: "en"},
		{name: "configured", lang: "es", passLang: true, want: "es"},
		{name: "empty configured value", passLang: true, want: "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan string, 3)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.Header.Get("Accept-Language")
				if r.URL.Path == "/api/autodiscover" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"ipgaze"}}`))
					return
				}
				if r.URL.Path == "/ip" {
					_, _ = w.Write([]byte("127.0.0.1"))
					return
				}
				_, _ = w.Write([]byte("ready"))
			}))
			defer server.Close()

			client := NewAPIClient(server.URL, "", "test-agent")
			if tc.passLang {
				client = NewAPIClient(server.URL, "", "test-agent", tc.lang)
			}
			if _, err := client.Autodiscover(context.Background()); err != nil {
				t.Fatalf("Autodiscover: %v", err)
			}
			if _, err := client.getMyIP(context.Background()); err != nil {
				t.Fatalf("getMyIP: %v", err)
			}
			if _, err := client.DownloadBinary(context.Background(), "ipgaze-cli-linux-amd64", filepath.Join(t.TempDir(), "client")); err != nil {
				t.Fatalf("DownloadBinary: %v", err)
			}
			for request := 0; request < 3; request++ {
				if got := <-seen; got != tc.want {
					t.Fatalf("request %d Accept-Language = %q, want %q", request+1, got, tc.want)
				}
			}
		})
	}
}
