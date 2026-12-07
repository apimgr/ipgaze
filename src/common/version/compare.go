package version

import (
	"strings"
	"time"
)

// FormatOf identifies a version format used by published CLI artifacts.
func FormatOf(value string) (string, bool) {
	if validSemVer(value) {
		return "stable", true
	}
	if strings.HasSuffix(value, "-beta") && len(value) == len("20060102150405-beta") {
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(value, "-beta")); err == nil {
			return "beta", true
		}
	}
	if len(value) >= 7 && len(value) < 40 {
		for _, char := range value {
			if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
				return "", false
			}
		}
		return "devel", true
	}
	return "", false
}

// IsOlder reports whether a must update to satisfy b under the declared
// release formats. Different formats and different devel commits are unequal.
func IsOlder(a, b string) bool {
	if a == b {
		return false
	}
	formatA, validA := FormatOf(a)
	formatB, validB := FormatOf(b)
	if !validA || !validB || formatA != formatB {
		return true
	}
	switch formatA {
	case "stable":
		return compareSemVer(a, b) < 0
	case "beta":
		return a < b
	case "devel":
		return true
	default:
		return true
	}
}

func validSemVer(value string) bool {
	if value == "" || strings.HasPrefix(value, "v") {
		return false
	}
	coreAndBuild := strings.Split(value, "+")
	if len(coreAndBuild) > 2 {
		return false
	}
	if len(coreAndBuild) == 2 && !validIdentifiers(coreAndBuild[1], false) {
		return false
	}
	coreAndPrerelease := strings.Split(coreAndBuild[0], "-")
	core := strings.Split(coreAndPrerelease[0], ".")
	if len(core) != 3 {
		return false
	}
	for _, component := range core {
		if !validNumeric(component) {
			return false
		}
	}
	return len(coreAndPrerelease) == 1 || validIdentifiers(strings.Join(coreAndPrerelease[1:], "-"), true)
}

func validIdentifiers(value string, rejectNumericLeadingZero bool) bool {
	if value == "" {
		return false
	}
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" {
			return false
		}
		numeric := true
		for _, char := range identifier {
			if char < '0' || char > '9' {
				numeric = false
			}
			if (char < '0' || char > '9') && (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') && char != '-' {
				return false
			}
		}
		if rejectNumericLeadingZero && numeric && len(identifier) > 1 && identifier[0] == '0' {
			return false
		}
	}
	return true
}

func validNumeric(value string) bool {
	if value == "" || len(value) > 1 && value[0] == '0' {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func compareSemVer(a, b string) int {
	coreA, prereleaseA := splitSemVer(a)
	coreB, prereleaseB := splitSemVer(b)
	for i := range coreA {
		if comparison := compareNumeric(coreA[i], coreB[i]); comparison != 0 {
			return comparison
		}
	}
	if len(prereleaseA) == 0 && len(prereleaseB) == 0 {
		return 0
	}
	if len(prereleaseA) == 0 {
		return 1
	}
	if len(prereleaseB) == 0 {
		return -1
	}
	for i := 0; i < len(prereleaseA) && i < len(prereleaseB); i++ {
		identifierA, identifierB := prereleaseA[i], prereleaseB[i]
		numericA, numericB := isNumeric(identifierA), isNumeric(identifierB)
		switch {
		case numericA && numericB:
			if comparison := compareNumeric(identifierA, identifierB); comparison != 0 {
				return comparison
			}
		case numericA:
			return -1
		case numericB:
			return 1
		case identifierA < identifierB:
			return -1
		case identifierA > identifierB:
			return 1
		}
	}
	if len(prereleaseA) < len(prereleaseB) {
		return -1
	}
	if len(prereleaseA) > len(prereleaseB) {
		return 1
	}
	return 0
}

func splitSemVer(value string) ([3]string, []string) {
	withoutBuild := strings.SplitN(value, "+", 2)[0]
	core, prerelease, hasPrerelease := strings.Cut(withoutBuild, "-")
	components := strings.Split(core, ".")
	result := [3]string{components[0], components[1], components[2]}
	if !hasPrerelease {
		return result, nil
	}
	return result, strings.Split(prerelease, ".")
}

func compareNumeric(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func isNumeric(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}
