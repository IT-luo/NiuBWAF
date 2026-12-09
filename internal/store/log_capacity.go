package store

import (
	"errors"
	"os"
)

type LogStreamCapacity struct {
	Bytes      int64 `json:"bytes"`
	QuotaBytes int64 `json:"quota_bytes"`
	Segments   int   `json:"segments"`
}

type LogCapacity struct {
	StorageCounters
	MetadataIncomplete bool              `json:"metadata_incomplete,omitempty"`
	Mode               string            `json:"mode"`
	DatabaseBytes      int64             `json:"database_bytes"`
	WALBytes           int64             `json:"wal_bytes"`
	Attack             LogStreamCapacity `json:"attack_files"`
	Audit              LogStreamCapacity `json:"audit_files"`
	QueueDepth         int               `json:"queue_depth"`
	QueueCapacity      int               `json:"queue_capacity"`
	Dropped            uint64            `json:"dropped_attack_logs"`
}

type StorageCounters struct {
	ShutdownRejected     uint64 `json:"attack_logs_shutdown_rejected"`
	QueueOverflow        uint64 `json:"attack_logs_queue_overflow"`
	DBWriteFailures      uint64 `json:"attack_logs_db_write_failed"`
	FileWriteFailures    uint64 `json:"attack_logs_file_write_failed"`
	TrafficFlushFailures uint64 `json:"traffic_flush_failures"`
	TrafficRetrySuccess  uint64 `json:"traffic_retry_success"`
	TrafficRetryFailure  uint64 `json:"traffic_retry_failure"`
	TrafficLostRequests  uint64 `json:"traffic_lost_requests"`
}

func (s *Store) StorageCounters() StorageCounters {
	return StorageCounters{
		ShutdownRejected: s.shutdownRejected.Load(),
		QueueOverflow:    s.droppedAttackLogs.Load(), DBWriteFailures: s.dbLogFailures.Load(), FileWriteFailures: s.fileLogFailures.Load(),
		TrafficFlushFailures: s.trafficFlushFailures.Load(), TrafficRetrySuccess: s.trafficRetrySuccess.Load(),
		TrafficRetryFailure: s.trafficRetryFailure.Load(), TrafficLostRequests: s.trafficLostRequests.Load(),
	}
}

func (c StorageCounters) DroppedLogs() uint64 {
	return c.QueueOverflow + c.ShutdownRejected + c.DBWriteFailures + c.FileWriteFailures
}

// LogCapacity reads filesystem metadata only. DatabaseBytes covers the shared
// database, including non-log tables. WALBytes is reported separately.
func (s *Store) LogCapacity() (LogCapacity, error) {
	counters := s.StorageCounters()
	c := LogCapacity{StorageCounters: counters, MetadataIncomplete: true, Mode: LogStorageSQLite, QueueDepth: len(s.logCh), QueueCapacity: cap(s.logCh), Dropped: counters.DroppedLogs()}
	if s.fileWrites {
		c.Mode = LogStorageFile
	}
	info, err := os.Stat(s.dbPath)
	if err != nil {
		return c, err
	}
	c.DatabaseBytes = info.Size()
	if info, err := os.Stat(s.dbPath + "-wal"); err == nil {
		c.WALBytes = info.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	if s.files != nil {
		for _, stream := range []struct {
			log fileLog
			dst *LogStreamCapacity
		}{{s.files.attack, &c.Attack}, {s.files.audit, &c.Audit}} {
			segments, err := stream.log.segments()
			if err != nil {
				return c, err
			}
			stream.dst.Segments = len(segments)
			stream.dst.QuotaBytes = stream.log.quota
			for _, segment := range segments {
				stream.dst.Bytes += segment.size
			}
		}
	}
	c.MetadataIncomplete = false
	return c, nil
}
