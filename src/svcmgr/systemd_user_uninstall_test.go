package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestStopRunningService(t *testing.T) {
	stopErr := errors.New("stop failed")
	tests := []struct {
		name      string
		state     string
		stop      func() error
		wantCalls int
		wantErr   bool
	}{
		{name: "stopped service", state: "stopped"},
		{name: "unknown service", state: ""},
		{
			name:  "running service stops",
			state: "running",
			stop: func() error {
				return nil
			},
			wantCalls: 1,
		},
		{
			name:  "running service stop failure aborts",
			state: "running",
			stop: func() error {
				return stopErr
			},
			wantCalls: 1,
			wantErr:   true,
		},
		{name: "running service without stop operation fails", state: "running", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			stop := tt.stop
			if tt.state == "running" && stop != nil {
				original := stop
				stop = func() error {
					calls++
					return original()
				}
			}
			err := stopRunningService(SystemServiceStatusInfo{State: tt.state}, stop)
			if (err != nil) != tt.wantErr {
				t.Fatalf("stopRunningService() error = %v, wantErr %v", err, tt.wantErr)
			}
			if calls != tt.wantCalls {
				t.Fatalf("stop calls = %d, want %d", calls, tt.wantCalls)
			}
		})
	}
}

func TestStopAndDisableSystemdUser(t *testing.T) {
	tests := []struct {
		name       string
		loadState  string
		showErr    error
		disableErr error
		wantCalls  [][]string
		wantErr    bool
	}{
		{
			name:      "missing unit",
			loadState: "not-found",
			wantCalls: [][]string{{"--user", "show", "--property=LoadState", "--value", "ipgaze.service"}},
		},
		{
			name:      "loaded unit is stopped and disabled",
			loadState: "loaded",
			wantCalls: [][]string{
				{"--user", "show", "--property=LoadState", "--value", "ipgaze.service"},
				{"--user", "disable", "--now", "ipgaze.service"},
			},
		},
		{
			name:      "inspection failure prevents removal path",
			showErr:   errors.New("user manager unavailable"),
			wantCalls: [][]string{{"--user", "show", "--property=LoadState", "--value", "ipgaze.service"}},
			wantErr:   true,
		},
		{
			name:       "disable failure is returned",
			loadState:  "loaded",
			disableErr: errors.New("stop failed"),
			wantCalls: [][]string{
				{"--user", "show", "--property=LoadState", "--value", "ipgaze.service"},
				{"--user", "disable", "--now", "ipgaze.service"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls [][]string
			err := stopAndDisableSystemdUser("ipgaze", func(args ...string) ([]byte, error) {
				calls = append(calls, append([]string(nil), args...))
				if len(calls) == 1 {
					return []byte(tt.loadState), tt.showErr
				}
				return nil, tt.disableErr
			})
			if (err != nil) != tt.wantErr {
				t.Fatalf("stopAndDisableSystemdUser() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(calls, tt.wantCalls) {
				t.Fatalf("calls = %#v, want %#v", calls, tt.wantCalls)
			}
		})
	}
}

func TestStopAndDisableSystemdSystemUsesSystemManager(t *testing.T) {
	var calls [][]string
	err := stopAndDisableSystemdService("ipgaze", false, func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		if len(calls) == 1 {
			return []byte("loaded"), nil
		}
		return nil, nil
	})
	if err != nil {
		t.Fatalf("stopAndDisableSystemdService() error = %v", err)
	}
	want := [][]string{
		{"show", "--property=LoadState", "--value", "ipgaze.service"},
		{"disable", "--now", "ipgaze.service"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %#v, want %#v", calls, want)
	}
}
