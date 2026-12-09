package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeRejectsFailedProviderAfterKeyChange(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer good":
			fmt.Fprint(w, `{"score":45}`)
		case "Bearer bad":
			http.Error(w, "denied", http.StatusUnauthorized)
		default:
			fmt.Fprint(w, `{"error":"invalid"}`)
		}
	}))
	defer s.Close()
	st := threatTestStore(t)
	st.SetSettings(map[string]string{"intel_provider": "generic", "intel_api_key": "good", "intel_api_url": s.URL + "/{ip}"})
	ti := NewThreatIntel(st)
	ti.client.Transport = s.Client().Transport
	ip := "1.2.3.4"
	if ti.Lookup(ip).Score != 45 {
		t.Fatal("initial lookup")
	}
	for _, key := range []string{"bad", "invalid"} {
		st.SetSetting("intel_api_key", key)
		if _, err := ti.Probe(ip); err == nil {
			t.Fatal("probe accepted", key)
		}
		if ti.Lookup(ip).Score != 0 {
			t.Fatal("stale result")
		}
	}
}

func TestIntelRetention(t *testing.T) {
	old := parseIDCLines("10.0.0.0/8|AWS\n192.0.2.0/24|GCP")
	merged := mergeIDC(old, parseIDCLines("172.16.0.0/12|AWS"))
	m := &IDCMatcher{dataDir: t.TempDir()}
	if err := m.saveCache(merged); err != nil {
		t.Fatal(err)
	}
	m.loadCache()
	if m.Match("192.0.2.1") != "GCP" || m.Match("10.0.0.1") != "" || m.Match("172.16.0.1") != "AWS" {
		t.Fatal("provider merge")
	}
	p := filepath.Join(m.dataDir, "cache")
	for _, v := range []string{"one", "two"} {
		if err := writeIntelCache(p, v); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	var value string
	if json.Unmarshal(b, &value) != nil || value != "two" {
		t.Fatal(string(b))
	}
	ti := NewThreatIntel(nil)
	for i := 0; i <= threatCacheMax; i++ {
		ti.cache[fmt.Sprint(i)] = threatEntry{expires: time.Now().Add(time.Hour)}
	}
	ti.pruneLocked()
	if len(ti.cache) == 0 || len(ti.cache) > threatCacheMax {
		t.Fatal(len(ti.cache))
	}
}

func TestConcurrentLookupsShareRequestButProbeBypassesCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > 1 {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `{"tags":[]}`)
	}))
	defer srv.Close()
	st := threatTestStore(t)
	if err := st.SetSettings(map[string]string{"intel_provider": "generic", "intel_api_key": "key", "intel_api_url": srv.URL + "/{ip}"}); err != nil {
		t.Fatal(err)
	}
	ti := NewThreatIntel(st)
	ti.client.Transport = srv.Client().Transport
	const ip = "192.0.2.1"
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ti.Lookup(ip).Unavailable {
				t.Error("valid empty tags rejected")
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("requests: %d", hits.Load())
	}
	if _, err := ti.Probe(ip); err == nil || hits.Load() != 2 {
		t.Fatal("probe reused cached response")
	}
}
func TestRefreshExclusionAndClose(t *testing.T) {
	var r intelRefresh
	if !r.begin() {
		t.Fatal("first refresh refused")
	}
	if r.begin() {
		t.Fatal("overlapping refresh")
	}
	r.writer.Unlock()
	r.Close()
	if r.begin() {
		t.Fatal("refresh after close")
	}
}
