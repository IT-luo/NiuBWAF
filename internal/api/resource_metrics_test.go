package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"niubwaf/internal/monitor"
)

func TestMetricsExposeLastCapacityInspection(t *testing.T) {
	a := metricsTestAPI(t)
	m, err := monitor.New(monitor.Config{Store: a.Store, DataDir: t.TempDir(), DiskUsage: func(string) (monitor.DiskUsage, error) {
		return monitor.DiskUsage{TotalBytes: 4096, AvailableBytes: 2048}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	a.Inspector = m
	if !m.Run(context.Background()) {
		t.Fatal("inspection did not finish")
	}
	s := m.Snapshot()
	if s.LogCapacity == nil || s.Disk == nil {
		t.Fatalf("missing capacity sample: %+v", s.Errors)
	}
	s.Disk.AvailableBytes = 0
	s.LogCapacity.QueueCapacity = 0
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	w := httptest.NewRecorder()
	a.metricsHandler(w, r)
	for _, line := range []string{"niubwaf_data_disk_available_bytes 2048", "niubwaf_attack_log_queue_capacity 8192", "niubwaf_attack_logs_dropped_total 0"} {
		if !strings.Contains(w.Body.String(), "\n"+line+"\n") {
			t.Errorf("missing metric %q", line)
		}
	}
}
