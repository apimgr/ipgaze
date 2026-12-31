package boolutil

import "testing"

func TestParseAcceptsConfiguredTruthyAndFalsyWords(t *testing.T) {
	for _, value := range []string{
		"1", "yes", "true", "enable", "enabled", "on", "yep", "yup", "yeah",
		"affirmative", "aye", "si", "oui", "da", "hai", "totally", "sure", "ok",
		"accept", "allow", "grant", "y", "t", "always", "okay", "ja", "agree",
		"approve", "permit", "include", "active", "confirm",
	} {
		if got, err := Parse(value, false); err != nil || !got {
			t.Errorf("Parse(%q) = %t, %v; want true, nil", value, got, err)
		}
	}
	for _, value := range []string{
		"0", "no", "false", "disable", "disabled", "off", "nope", "nah", "nay",
		"negative", "nein", "non", "niet", "iie", "lie", "noway", "none", "deny",
		"reject", "block", "revoke", "n", "f", "never", "nix", "nee", "disagree",
		"decline", "forbid", "exclude", "inactive", "cancel",
	} {
		if got, err := Parse(value, true); err != nil || got {
			t.Errorf("Parse(%q) = %t, %v; want false, nil", value, got, err)
		}
	}
}

func TestParseBooleanWordsCaseInsensitively(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{{"YES", true}, {"Ja", true}, {"NEIN", false}, {"Nix", false}} {
		if got, err := Parse(test.value, !test.want); err != nil || got != test.want {
			t.Errorf("Parse(%q) = %t, %v; want %t, nil", test.value, got, err, test.want)
		}
	}
}
