package run

import "fmt"

func formatHumanBytes(bytes uint64) string {
	const unit = 1024
	units := [...]string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	if bytes < unit {
		return fmt.Sprintf("%d %s", bytes, units[0])
	}

	value := float64(bytes)
	unitIndex := 0
	for value >= unit && unitIndex < len(units)-1 {
		value /= unit
		unitIndex++
	}
	return fmt.Sprintf("%.1f %s", value, units[unitIndex])
}
