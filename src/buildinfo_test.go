package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/common/boolutil"
)

func TestBuildInfoMatchesSpecification(t *testing.T) {
	ai, err := os.ReadFile("../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	versionMatch := regexp.MustCompile(`(?m)^# .* - [0-9]+\.[0-9]+\.([0-9]{12})$`).FindSubmatch(ai)
	if len(versionMatch) != 2 || string(versionMatch[1]) != ipgaze_SPEC_VERSION {
		t.Fatalf("project spec version %q does not match AI.md title timestamp", ipgaze_SPEC_VERSION)
	}

	spec, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	appReset, specCutoff, specFloor := readAppResetOverride(string(spec))
	wantReset, err := boolutil.Parse(appReset, false)
	if err != nil {
		wantReset = false
	}
	gotReset, err := boolutil.Parse(AppReset, false)
	if err != nil || gotReset != wantReset {
		t.Fatalf("AppReset %q disagrees with SPEC.md app_reset %q", AppReset, appReset)
	}

	cutoffMatch := regexp.MustCompile("(?m)The \\*\\*reset cutoff\\*\\* is `([0-9]{12})`\\.").FindSubmatch(ai)
	if len(cutoffMatch) != 2 {
		t.Fatal("AI.md does not define a 12 digit reset cutoff")
	}
	wantCutoff := string(cutoffMatch[1])
	if wantReset && specCutoff > wantCutoff {
		wantCutoff = specCutoff
	}
	if AppResetCutoff != wantCutoff {
		t.Fatalf("AppResetCutoff %q does not match required cutoff %q", AppResetCutoff, wantCutoff)
	}
	if AppResetFloor != specFloor {
		t.Fatalf("AppResetFloor %q does not match SPEC.md reset_floor %q", AppResetFloor, specFloor)
	}
	if AppResetBaseCutoff != string(cutoffMatch[1]) {
		t.Fatalf("AppResetBaseCutoff %q does not match AI.md reset cutoff %q", AppResetBaseCutoff, cutoffMatch[1])
	}
	if AppResetFloor != "" && (len(AppResetFloor) != 12 || !regexp.MustCompile(`^[0-9]{12}$`).MatchString(AppResetFloor)) {
		t.Fatalf("SPEC.md reset_floor must be a 12 digit YYYYMMDDHHMM value, got %q", AppResetFloor)
	}
}

func readAppResetOverride(spec string) (string, string, string) {
	section, fenced := false, false
	appReset, cutoff, floor := "", "", ""
	for _, line := range strings.Split(spec, "\n") {
		if strings.HasPrefix(line, "## ") {
			section = line == "## App reset"
			fenced = false
			continue
		}
		if !section {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if fenced || strings.HasPrefix(strings.TrimSpace(line), "<!--") {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "app_reset":
			if appReset != "" && appReset != strings.TrimSpace(value) {
				return "invalid", cutoff, floor
			}
			appReset = strings.TrimSpace(value)
		case "reset_cutoff":
			cutoff = strings.TrimSpace(value)
		case "reset_floor":
			floor = strings.TrimSpace(value)
		}
	}
	return appReset, cutoff, floor
}
