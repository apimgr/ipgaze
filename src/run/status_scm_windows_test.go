//go:build windows

package run

import (
	"encoding/json"
	"errors"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestAddWindowsServiceStatus(t *testing.T) {
	body, err := addWindowsServiceStatus([]byte(`{"status":"healthy"}`), func() (serviceStatus, error) {
		return serviceStatus{State: windowsServiceStateName(svc.Running)}, nil
	})
	if err != nil {
		t.Fatalf("addWindowsServiceStatus: %v", err)
	}
	var report map[string]any
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("decode status report: %v", err)
	}
	service, ok := report["service"].(map[string]any)
	if !ok || service["state"] != "running" || report["status"] != "healthy" {
		t.Fatalf("status report = %#v, want healthy report with running service", report)
	}
}

func TestAddWindowsServiceStatusFailureDoesNotFailReport(t *testing.T) {
	body, err := addWindowsServiceStatus([]byte(`{"status":"degraded"}`), func() (serviceStatus, error) {
		return serviceStatus{}, syscall.Errno(windows.ERROR_ACCESS_DENIED)
	})
	if err != nil {
		t.Fatalf("addWindowsServiceStatus: %v", err)
	}
	var report map[string]any
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("decode status report: %v", err)
	}
	service, ok := report["service"].(map[string]any)
	if !ok || service["state"] != "unknown" || service["failure"] != "access_denied" || report["status"] != "degraded" {
		t.Fatalf("status report = %#v, want degraded report with unknown/access_denied service", report)
	}
	if got := windowsServiceFailureClass(errors.New("unclassified")); got != "query_failed" {
		t.Fatalf("failure class = %q, want query_failed", got)
	}
	if got := windowsServiceFailureClass(windowsRPCServerUnavailable); got != "rpc_error" {
		t.Fatalf("RPC failure class = %q, want rpc_error", got)
	}
}
