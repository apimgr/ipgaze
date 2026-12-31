package boolutil

import (
	"fmt"
	"strings"
)

var truthyValues = map[string]struct{}{
	"1": {}, "y": {}, "t": {},
	"yes": {}, "true": {}, "on": {}, "ok": {},
	"okay": {}, "ja": {}, "agree": {}, "approve": {}, "permit": {},
	"include": {}, "active": {}, "confirm": {}, "always": {},
	"enable": {}, "enabled": {},
	"yep": {}, "yup": {}, "yeah": {},
	"aye": {}, "si": {}, "oui": {}, "da": {}, "hai": {},
	"affirmative": {}, "accept": {}, "allow": {}, "grant": {},
	"sure": {}, "totally": {},
}

var falsyValues = map[string]struct{}{
	"0": {}, "n": {}, "f": {},
	"no": {}, "false": {}, "off": {},
	"disable": {}, "disabled": {},
	"nope": {}, "nah": {}, "nay": {},
	"nein": {}, "non": {}, "niet": {}, "iie": {}, "lie": {},
	"negative": {}, "reject": {}, "block": {}, "revoke": {},
	"deny": {}, "never": {}, "noway": {}, "none": {}, "nix": {},
	"nee": {}, "disagree": {}, "decline": {}, "forbid": {},
	"exclude": {}, "inactive": {}, "cancel": {},
}

func Parse(value string, defaultValue bool) (bool, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return defaultValue, nil
	}
	if _, ok := truthyValues[value]; ok {
		return true, nil
	}
	if _, ok := falsyValues[value]; ok {
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean value: %q", value)
}

func IsTruthy(value string) bool {
	_, ok := truthyValues[strings.TrimSpace(strings.ToLower(value))]
	return ok
}

func IsFalsy(value string) bool {
	_, ok := falsyValues[strings.TrimSpace(strings.ToLower(value))]
	return ok
}
