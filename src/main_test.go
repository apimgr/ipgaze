package main

import (
	"errors"
	"strings"
	"testing"
)

func TestUsageErrorMessageIncludesProblemAndHint(t *testing.T) {
	got := usageErrorMessage("en", "ipgaze", errors.New("flag provided but not defined: -bad"))
	want := "Invalid command line: flag provided but not defined: -bad\nRun ipgaze --help for usage."
	if got != want {
		t.Fatalf("usageErrorMessage() = %q, want %q", got, want)
	}
}

func TestUsageHintMessagePreservesSpecificProblem(t *testing.T) {
	got := usageHintMessage("en", "ipgaze", "Invalid color: rainbow")
	want := "Invalid color: rainbow\nRun ipgaze --help for usage."
	if got != want {
		t.Fatalf("usageHintMessage() = %q, want %q", got, want)
	}
}

func TestRuntimeErrorsUseActualBinaryName(t *testing.T) {
	if got, want := runtimeErrorMessage("en", "renamed-server", "bind failed"), "renamed-server failed: bind failed"; got != want {
		t.Fatalf("runtimeErrorMessage() = %q, want %q", got, want)
	}
	if got, want := configurationErrorMessage("en", "renamed-server", "bad config"), "renamed-server: unable to load configuration: bad config"; got != want {
		t.Fatalf("configurationErrorMessage() = %q, want %q", got, want)
	}
}

func TestCommandFlagSetReturnsUsageErrorsToCaller(t *testing.T) {
	flags := newCommandFlagSet("ipgaze")
	err := flags.Parse([]string{"--unknown"})
	if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
		t.Fatalf("Parse error = %v, want an unknown-flag error", err)
	}
}
