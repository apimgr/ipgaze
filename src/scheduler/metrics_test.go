package scheduler

import (
	"errors"
	"testing"
	"time"

	smetrics "github.com/apimgr/ipgaze/src/server/metrics"
	dto "github.com/prometheus/client_model/go"
)

// RecordTaskStart / RecordTaskEnd delegate to Prometheus counters which are
// registered at package init.  Calling them must not panic.

func TestRecordTaskStart_NoPanic(t *testing.T) {
	RecordTaskStart("test_task")
}

func TestRecordTaskEnd_Success_NoPanic(t *testing.T) {
	RecordTaskStart("task_ok")
	RecordTaskEnd("task_ok", 100*time.Millisecond, nil)
}

func TestRecordTaskEnd_Failure_NoPanic(t *testing.T) {
	const task = "task_fail"
	metric := smetrics.SchedulerTasksTotal.WithLabelValues(task, "error")
	before := &dto.Metric{}
	if err := metric.Write(before); err != nil {
		t.Fatalf("read task failure metric: %v", err)
	}
	RecordTaskStart(task)
	RecordTaskEnd(task, 50*time.Millisecond, errors.New("oops"))
	after := &dto.Metric{}
	if err := metric.Write(after); err != nil {
		t.Fatalf("read task failure metric: %v", err)
	}
	if got := after.GetCounter().GetValue() - before.GetCounter().GetValue(); got != 1 {
		t.Fatalf("scheduler error counter increment = %v, want 1", got)
	}
}

func TestRecordTaskEnd_ZeroDuration_NoPanic(t *testing.T) {
	RecordTaskStart("task_zero")
	RecordTaskEnd("task_zero", 0, nil)
}
