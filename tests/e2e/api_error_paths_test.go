//go:build e2e

package e2e

import (
	"io"
	"net/http"
	"testing"
	"time"
)

func TestOpenAPIUnknownAndWrongMethodErrorPaths(t *testing.T) {
	for _, test := range []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{name: "unknown API route", method: http.MethodGet, path: "/api/v1/route-that-does-not-exist", want: http.StatusNotFound},
		{name: "wrong method", method: http.MethodPost, path: "/api/v1/server/healthz", want: http.StatusMethodNotAllowed},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(test.method, baseURL+test.path, nil)
			if err != nil {
				t.Fatalf("build %s request: %v", test.name, err)
			}
			request.Header.Set("Accept", "application/json")
			request.Header.Set("User-Agent", browserUserAgent)
			client := &http.Client{Timeout: 10 * time.Second}
			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("request %s: %v", test.path, err)
			}
			_, readErr := io.Copy(io.Discard, response.Body)
			closeErr := response.Body.Close()
			if readErr != nil {
				t.Fatalf("read %s response: %v", test.path, readErr)
			}
			if closeErr != nil {
				t.Fatalf("close %s response: %v", test.path, closeErr)
			}
			if response.StatusCode != test.want {
				t.Fatalf("%s %s returned %d, want %d", test.method, test.path, response.StatusCode, test.want)
			}
		})
	}
}
