package run

import "testing"

func TestMayApplyStagedUpdate(t *testing.T) {
	tests := []struct {
		name            string
		startedElevated bool
		windowsService  bool
		want            bool
	}{
		{name: "elevated administrator", startedElevated: true, want: true},
		{name: "Windows service", startedElevated: true, windowsService: true, want: false},
		{name: "unprivileged process", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := mayApplyStagedUpdate(test.startedElevated, test.windowsService); got != test.want {
				t.Fatalf("mayApplyStagedUpdate() = %t, want %t", got, test.want)
			}
		})
	}
}
