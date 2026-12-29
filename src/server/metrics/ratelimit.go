package metrics

// RecordRateLimitDecision records only the fixed label vocabulary from PART 20.
func RecordRateLimitDecision(limit string, allowed bool) {
	switch limit {
	case "global", "per_ip", "per_user", "per_endpoint":
	default:
		return
	}
	status := "limited"
	if allowed {
		status = "allowed"
	} else {
		RateLimitBlockedTotal.WithLabelValues(limit).Inc()
	}
	RateLimitRequestsTotal.WithLabelValues(limit, status).Inc()
}
