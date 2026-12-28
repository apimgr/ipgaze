package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/client/api"
)

func TestRenderRecordSupportsSpecifiedFormats(t *testing.T) {
	response := &api.IPResponse{IP: "8.8.8.8"}
	for _, format := range []string{"table", "json", "plain"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			if err := renderRecord(&output, format, response); err != nil {
				t.Fatalf("renderRecord(%q) error = %v", format, err)
			}
			if !strings.Contains(output.String(), response.IP) {
				t.Fatalf("renderRecord(%q) output %q does not include IP %q", format, output.String(), response.IP)
			}
		})
	}
}

func TestRenderRecordRejectsUnspecifiedFormats(t *testing.T) {
	for _, format := range []string{"yaml", "csv", "auto"} {
		t.Run(format, func(t *testing.T) {
			if err := renderRecord(&bytes.Buffer{}, format, &api.IPResponse{IP: "8.8.8.8"}); err == nil {
				t.Fatalf("renderRecord(%q) succeeded, want unsupported format error", format)
			}
		})
	}
}

func TestRenderPortCheckSupportsSpecifiedFormats(t *testing.T) {
	response := &api.PortCheckResponse{IP: "203.0.113.4", Port: 443, Reachable: true}
	for _, format := range []string{"table", "json", "plain"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			if err := renderPortCheck(&output, format, response, "en"); err != nil {
				t.Fatalf("renderPortCheck(%q): %v", format, err)
			}
			for _, want := range []string{"203.0.113.4", "443", "reachable"} {
				if !strings.Contains(output.String(), want) {
					t.Errorf("renderPortCheck(%q) output %q does not include %q", format, output.String(), want)
				}
			}
		})
	}
}
