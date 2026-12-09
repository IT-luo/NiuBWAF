package metrics

import (
	"strings"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestLogCapacityReportsFailuresWithoutDiskMetadata(t *testing.T) {
	c := store.LogCapacity{MetadataIncomplete: true, Dropped: 14, StorageCounters: store.StorageCounters{
		ShutdownRejected: 8,
		QueueOverflow:    1, DBWriteFailures: 2, FileWriteFailures: 3,
		TrafficFlushFailures: 4, TrafficRetrySuccess: 5, TrafficRetryFailure: 6, TrafficLostRequests: 7,
	}}
	var w strings.Builder
	WriteLogCapacity(&w, c, time.Unix(123, 0))
	for _, metric := range []string{
		"attack_logs_dropped_total 14", "attack_logs_queue_overflow_total 1", "attack_logs_db_write_failed_total 2", "attack_logs_shutdown_rejected_total 8",
		"attack_logs_file_write_failed_total 3", "traffic_flush_failures_total 4", "traffic_retry_success_total 5",
		"traffic_retry_failure_total 6", "traffic_lost_requests_total 7",
	} {
		if !strings.Contains(w.String(), "\nniubwaf_"+metric+"\n") {
			t.Errorf("missing %s", metric)
		}
	}
	if strings.Contains(w.String(), "niubwaf_database_bytes") {
		t.Fatal("published missing metadata as a capacity sample")
	}
}
