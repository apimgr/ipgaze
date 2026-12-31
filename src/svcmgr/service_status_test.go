package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestServiceStatusQueryDistinguishesInactiveStateFromManagerFailure(t *testing.T) {
	managerErr := errors.New("manager unavailable")
	tests := []struct {
		name           string
		output         []byte
		err            error
		inactiveMarker string
		wantErr        bool
	}{
		{name: "running query", output: []byte("active\n")},
		{name: "expected inactive query", output: []byte("inactive\n"), err: managerErr, inactiveMarker: "inactive"},
		{name: "unexpected manager failure", output: []byte("connection refused"), err: managerErr, inactiveMarker: "inactive", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			output, err := serviceStatusQueryWith(func(args ...string) ([]byte, error) {
				calls++
				if !reflect.DeepEqual(args, []string{"manager", "status"}) {
					t.Fatalf("status command args = %v", args)
				}
				return test.output, test.err
			}, []string{"manager", "status"}, test.inactiveMarker)
			if (err != nil) != test.wantErr {
				t.Fatalf("serviceStatusQueryWith() error = %v, wantErr %t", err, test.wantErr)
			}
			if test.wantErr {
				if !errors.Is(err, managerErr) {
					t.Fatalf("status error = %v, want wrapped manager error", err)
				}
			} else if string(output) != string(test.output) {
				t.Fatalf("status output = %q, want %q", output, test.output)
			}
			if calls != 1 {
				t.Fatalf("status command calls = %d, want 1", calls)
			}
		})
	}
}

func TestServiceStatusQueryAcceptsProviderInactiveMarkers(t *testing.T) {
	for _, marker := range []string{"inactive", "disabled", "stopped", "is stopped", "down:", "not running", "could not find service", "1060"} {
		t.Run(marker, func(t *testing.T) {
			want := errors.New("provider returned inactive state")
			output, err := serviceStatusQueryWith(func(...string) ([]byte, error) {
				return []byte(marker), want
			}, []string{"manager", "status"}, marker)
			if err != nil || string(output) != marker {
				t.Fatalf("status query output=%q err=%v; want recognized inactive marker", output, err)
			}
		})
	}
}
