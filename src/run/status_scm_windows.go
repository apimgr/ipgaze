//go:build windows

package run

import (
	"encoding/json"
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	windowsRPCServerUnavailable syscall.Errno = 1722
	windowsRPCCallFailed        syscall.Errno = 1726
)

type serviceStatus struct {
	State   string `json:"state"`
	Failure string `json:"failure,omitempty"`
}

func addPlatformServiceStatus(body []byte) ([]byte, error) {
	return addWindowsServiceStatus(body, queryWindowsServiceStatus)
}

func addWindowsServiceStatus(body []byte, query func() (serviceStatus, error)) ([]byte, error) {
	status, err := query()
	if err != nil {
		status = serviceStatus{State: "unknown", Failure: windowsServiceFailureClass(err)}
	}
	var report map[string]json.RawMessage
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		return nil, err
	}
	report["service"] = encoded
	return json.MarshalIndent(report, "", "  ")
}

func queryWindowsServiceStatus() (serviceStatus, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return serviceStatus{}, err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService("ipgaze")
	if err != nil {
		return serviceStatus{}, err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return serviceStatus{}, err
	}
	return serviceStatus{State: windowsServiceStateName(status.State)}, nil
}

func windowsServiceStateName(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start_pending"
	case svc.StopPending:
		return "stop_pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue_pending"
	case svc.PausePending:
		return "pause_pending"
	case svc.Paused:
		return "paused"
	default:
		return "unknown"
	}
}

func windowsServiceFailureClass(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_ACCESS_DENIED:
			return "access_denied"
		case windows.ERROR_SERVICE_DOES_NOT_EXIST:
			return "service_not_installed"
		case windowsRPCServerUnavailable, windowsRPCCallFailed:
			return "rpc_error"
		}
	}
	return "query_failed"
}
