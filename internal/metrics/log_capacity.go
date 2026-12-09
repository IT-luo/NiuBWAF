package metrics

import (
	"fmt"
	"io"
	"time"

	"niubwaf/internal/store"
)

func WriteLogCapacity(w io.Writer, c store.LogCapacity, at time.Time) {
	gauge := func(name string, value int64) {
		fmt.Fprintf(w, "# TYPE niubwaf_%s gauge\nniubwaf_%s %d\n", name, name, value)
	}
	gauge("log_capacity_sample_timestamp_seconds", at.Unix())
	gauge("attack_log_queue_depth", int64(c.QueueDepth))
	gauge("attack_log_queue_capacity", int64(c.QueueCapacity))
	counter := func(name string, value uint64) {
		fmt.Fprintf(w, "# TYPE niubwaf_%s_total counter\nniubwaf_%s_total %d\n", name, name, value)
	}
	counter("attack_logs_dropped", c.Dropped)
	counter("attack_logs_queue_overflow", c.QueueOverflow)
	counter("attack_logs_shutdown_rejected", c.ShutdownRejected)
	counter("attack_logs_db_write_failed", c.DBWriteFailures)
	counter("attack_logs_file_write_failed", c.FileWriteFailures)
	counter("traffic_flush_failures", c.TrafficFlushFailures)
	counter("traffic_retry_success", c.TrafficRetrySuccess)
	counter("traffic_retry_failure", c.TrafficRetryFailure)
	counter("traffic_lost_requests", c.TrafficLostRequests)
	if c.MetadataIncomplete {
		return
	}
	gauge("database_bytes", c.DatabaseBytes)
	gauge("database_wal_bytes", c.WALBytes)
	gauge("attack_log_file_bytes", c.Attack.Bytes)
	gauge("attack_log_file_quota_bytes", c.Attack.QuotaBytes)
	gauge("audit_log_file_bytes", c.Audit.Bytes)
	gauge("audit_log_file_quota_bytes", c.Audit.QuotaBytes)
}
