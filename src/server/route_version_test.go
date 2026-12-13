package server

import "testing"

func TestVersionedAPIPathRecognizesConfiguredRoutesAndAliases(t *testing.T) {
	for _, test := range []struct {
		path string
		want bool
	}{
		{path: "/api/v1", want: true},
		{path: "/api/v2/server/healthz", want: true},
		{path: "/api/release-2/server/about", want: true},
		{path: "/api/autodiscover", want: false},
		{path: "/api/metrics/server", want: false},
		{path: "/api/graphql", want: false},
		{path: "/api", want: false},
		{path: "/api//ip", want: false},
	} {
		t.Run(test.path, func(t *testing.T) {
			if got := isVersionedAPIPath(test.path); got != test.want {
				t.Fatalf("isVersionedAPIPath(%q) = %v, want %v", test.path, got, test.want)
			}
		})
	}
}

func TestIsVersionedAPISuffix(t *testing.T) {
	if !isVersionedAPISuffix("/api/v2/server/healthz", "server/healthz") {
		t.Fatal("configured versioned health route was not recognized")
	}
	if isVersionedAPISuffix("/api/healthz/server/healthz", "server/healthz") {
		t.Fatal("unversioned API alias was recognized as a versioned route")
	}
}
