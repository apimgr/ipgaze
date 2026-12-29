package metrics

import (
	"testing"

	dto "github.com/prometheus/client_model/go"
)

func metricCounterValue(t *testing.T, counter interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	metric := &dto.Metric{}
	if err := counter.Write(metric); err != nil {
		t.Fatalf("write metric: %v", err)
	}
	return metric.GetCounter().GetValue()
}

func TestRecordRateLimitDecisionUsesOnlyFixedLabels(t *testing.T) {
	requests := RateLimitRequestsTotal.WithLabelValues("per_user", "allowed")
	blocked := RateLimitBlockedTotal.WithLabelValues("per_user")
	requestsBefore := metricCounterValue(t, requests)
	blockedBefore := metricCounterValue(t, blocked)

	RecordRateLimitDecision("per_user", true)
	RecordRateLimitDecision("per_user", false)
	RecordRateLimitDecision("raw-client-address", false)

	if got := metricCounterValue(t, requests); got != requestsBefore+1 {
		t.Errorf("allowed requests counter = %v; want %v", got, requestsBefore+1)
	}
	if got := metricCounterValue(t, blocked); got != blockedBefore+1 {
		t.Errorf("blocked counter = %v; want %v", got, blockedBefore+1)
	}
}
