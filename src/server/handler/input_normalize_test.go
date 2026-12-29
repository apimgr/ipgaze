package handler

import "testing"

func TestNormalizeTextInputTrimsOuterWhitespace(t *testing.T) {
	if got := normalizeTextInput(" \t value \n"); got != "value" {
		t.Fatalf("normalized text = %q, want %q", got, "value")
	}
}

func TestValidatePasswordInputRejectsOuterWhitespace(t *testing.T) {
	for _, value := range []string{" pass", "pass ", "\tpass\n"} {
		if _, ok := validatePasswordInput(value); ok {
			t.Errorf("password %q with outer whitespace was accepted", value)
		}
	}
	if got, ok := validatePasswordInput(" pass "); ok || got != "" {
		t.Fatalf("invalid password result = %q, %v", got, ok)
	}
	if got, ok := validatePasswordInput("pass word"); !ok || got != "pass word" {
		t.Fatalf("valid password result = %q, %v", got, ok)
	}
}
