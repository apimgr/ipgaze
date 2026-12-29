package handler

import "testing"

func TestPageContainerWidthMatchesPageKind(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "home hero", path: "/", want: "container-lg"},
		{name: "port tool", path: "/port", want: "container-xs"},
		{name: "port result", path: "/port/443", want: "container-xs"},
		{name: "preferences settings", path: "/server/preferences", want: "container-md"},
		{name: "token panels use default container", path: "/server/preferences/tokens", want: ""},
		{name: "preferences sync settings", path: "/server/preferences/sync", want: "container-md"},
		{name: "multi-field report form", path: "/server/contact", want: "container-md"},
		{name: "content page", path: "/server/about", want: "container-md"},
		{name: "help content", path: "/server/help/mcp", want: "container-md"},
		{name: "health panels use default container", path: "/server/healthz", want: ""},
		{name: "component gallery uses default container", path: "/debug/components", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := pageContainerWidthClass(test.path); got != test.want {
				t.Fatalf("pageContainerWidthClass(%q) = %q, want %q", test.path, got, test.want)
			}
		})
	}
}
