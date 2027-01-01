//go:build !windows

package svcmgr

import "testing"

func TestHasServiceManagerEnvironmentIncludesOpenRC(t *testing.T) {
	tests := []struct {
		name string
		args [4]string
		want bool
	}{
		{name: "manual process", want: false},
		{name: "systemd", args: [4]string{"invocation", "", "", ""}, want: true},
		{name: "runit", args: [4]string{"", "/service/ipgaze", "", ""}, want: true},
		{name: "s6", args: [4]string{"", "", "1", ""}, want: true},
		{name: "OpenRC", args: [4]string{"", "", "", "ipgaze"}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := hasServiceManagerEnvironment(test.args[0], test.args[1], test.args[2], test.args[3])
			if got != test.want {
				t.Fatalf("hasServiceManagerEnvironment() = %t, want %t", got, test.want)
			}
		})
	}
}
