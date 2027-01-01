package run

import (
	"bytes"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/svcmgr"
)

func TestUnavailableUserServiceInstallNoticeReturnsNormally(t *testing.T) {
	var output bytes.Buffer
	handled, err := writeUnavailableUserServiceNotice(&output, "en", "linux", svcmgr.ServiceOpenRC)
	if err != nil {
		t.Fatalf("write unavailable user service notice: %v", err)
	}
	if !handled {
		t.Fatal("unavailable user service install was not handled")
	}
	want := i18n.TranslateFormat("en", "cli.service_user_unavailable", "command", projectName+" --daemon")
	if got := strings.TrimSuffix(output.String(), "\n"); got != want {
		t.Fatalf("notice = %q, want %q", got, want)
	}
}

func TestUserServiceInstallNoticeDoesNotHandleSupportedManager(t *testing.T) {
	var output bytes.Buffer
	handled, err := writeUnavailableUserServiceNotice(&output, "en", "linux", svcmgr.ServiceSystemd)
	if err != nil {
		t.Fatalf("check supported user service manager: %v", err)
	}
	if handled {
		t.Fatal("supported user service manager was treated as unavailable")
	}
	if output.Len() != 0 {
		t.Fatalf("unexpected output for supported user service manager: %q", output.String())
	}
}

func TestRequiresServiceElevation(t *testing.T) {
	for _, test := range []struct {
		name                        string
		command                     string
		elevated                    bool
		currentUserServiceInstalled bool
		want                        bool
	}{
		{name: "system install needs elevation", command: "--install", want: true},
		{name: "elevated install does not need escalation", command: "--install", elevated: true},
		{name: "system uninstall needs elevation", command: "--uninstall", want: true},
		{name: "user service uninstall does not need elevation", command: "--uninstall", currentUserServiceInstalled: true},
		{name: "elevated user service uninstall does not need escalation", command: "--uninstall", elevated: true, currentUserServiceInstalled: true},
		{name: "ordinary service action does not request elevation", command: "restart"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := requiresServiceElevation(test.command, test.elevated, test.currentUserServiceInstalled); got != test.want {
				t.Fatalf("requiresServiceElevation(%q, %t, %t) = %t, want %t", test.command, test.elevated, test.currentUserServiceInstalled, got, test.want)
			}
		})
	}
}
