package schedule

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Normalize validates a five-field cron expression or supported schedule
// alias and returns its scheduler representation.
func Normalize(value string) (string, error) {
	switch value {
	case "@hourly":
		return "0 * * * *", nil
	case "@daily":
		return "0 0 * * *", nil
	case "@weekly":
		return "0 0 * * 0", nil
	case "@monthly":
		return "0 0 1 * *", nil
	}
	if strings.HasPrefix(value, "@every ") {
		duration, err := time.ParseDuration(strings.TrimPrefix(value, "@every "))
		if err != nil || duration < 10*time.Second {
			return "", fmt.Errorf("invalid @every duration %q", value)
		}
		return value, nil
	}
	fields := strings.Fields(value)
	if len(fields) != 5 {
		return "", fmt.Errorf("cron schedule must have five fields: %q", value)
	}
	fields[3] = NormalizeNames(fields[3], false)
	fields[4] = NormalizeNames(fields[4], true)
	for index, limits := range [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}} {
		if _, err := ParseField(fields[index], limits[0], limits[1]); err != nil {
			return "", fmt.Errorf("invalid cron schedule %q: %w", value, err)
		}
	}
	return strings.Join(fields, " "), nil
}

// NormalizeNames converts month and weekday names into numeric cron fields.
func NormalizeNames(field string, weekday bool) string {
	aliases := []string{"JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"}
	if weekday {
		aliases = []string{"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"}
	}
	replacements := make([]string, 0, len(aliases)*2)
	for index, name := range aliases {
		value := strconv.Itoa(index + 1)
		if weekday {
			value = strconv.Itoa(index)
		}
		replacements = append(replacements, name, value)
	}
	return strings.NewReplacer(replacements...).Replace(strings.ToUpper(field))
}

// ParseField parses one numeric cron field into its selected values.
func ParseField(field string, min, max int) (map[int]bool, error) {
	values := make(map[int]bool)
	for _, part := range strings.Split(field, ",") {
		step := 1
		base := part
		if pair := strings.SplitN(part, "/", 2); len(pair) == 2 {
			base = pair[0]
			n, err := strconv.Atoi(pair[1])
			if err != nil || n < 1 {
				return nil, fmt.Errorf("invalid step %q", part)
			}
			step = n
		}
		lo, hi := min, max
		if base != "*" {
			bounds := strings.SplitN(base, "-", 2)
			a, err := strconv.Atoi(bounds[0])
			if err != nil {
				return nil, fmt.Errorf("invalid value %q", base)
			}
			lo = a
			hi = a
			if len(bounds) == 2 {
				hi, err = strconv.Atoi(bounds[1])
				if err != nil {
					return nil, fmt.Errorf("invalid range %q", base)
				}
			}
		}
		if lo < min || hi > max || lo > hi {
			return nil, fmt.Errorf("out of range %q", part)
		}
		for value := lo; value <= hi; value += step {
			values[value] = true
		}
	}
	return values, nil
}
