package api

import (
	"fmt"
	"net/http"

	"niubwaf/internal/metrics"
)

func (a *API) serveResourceMetrics(w http.ResponseWriter, r *http.Request) {
	metrics.Default.Handler().ServeHTTP(w, r)
	if a.Inspector == nil {
		return
	}
	snapshot := a.Inspector.Snapshot()
	if snapshot.Disk != nil {
		fmt.Fprintf(w, "# TYPE niubwaf_data_disk_total_bytes gauge\nniubwaf_data_disk_total_bytes %d\n# TYPE niubwaf_data_disk_available_bytes gauge\nniubwaf_data_disk_available_bytes %d\n", snapshot.Disk.TotalBytes, snapshot.Disk.AvailableBytes)
	}
	if snapshot.LogCapacity != nil {
		metrics.WriteLogCapacity(w, *snapshot.LogCapacity, snapshot.LastRun)
	}
}
