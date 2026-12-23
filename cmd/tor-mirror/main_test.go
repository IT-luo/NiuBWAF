package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"niubwaf/internal/torfeed"
)

func TestMirrorSyncPreservesLastGoodFile(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&b, "192.0.2.%d\n", i)
	}
	current := torfeed.SnapshotHeader + "2025-01-01T00:00:00Z\n" + b.String()
	changed := current + "198.51.100.1\n"
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, list string
		upstream   int
		write      int
		check      bool
		fail       bool
	}{
		{name: "changed", list: changed, write: 200},
		{name: "same addresses reordered and with a comment", list: "# snapshot\n192.0.2.1\n" + current},
		{name: "check only", list: changed, check: true},
		{name: "unavailable", upstream: 503, fail: true},
		{name: "empty", list: "# no addresses", fail: true},
		{name: "mixed error page", list: changed + "<html>error</html>\n", fail: true},
		{name: "valid but truncated", list: "192.0.2.1\n", fail: true},
		{name: "concurrent edit", list: changed, write: 409, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			puts := 0
			stored := current
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/official":
					if tc.upstream != 0 {
						w.WriteHeader(tc.upstream)
						return
					}
					fmt.Fprint(w, tc.list)
				case r.URL.Path == "/mirror" && r.Method == http.MethodGet && r.URL.Query().Get("ref") == "main":
					json.NewEncoder(w).Encode(map[string]string{
						"sha": sha, "type": "file", "encoding": "base64",
						"content": base64.StdEncoding.EncodeToString([]byte(stored)),
					})
				case r.URL.Path == "/mirror" && r.Method == http.MethodPut:
					puts++
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
						r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" || body["sha"] != sha ||
						body["access_token"] != "fixture" || body["branch"] != "main" {
						t.Error("invalid authenticated compare-and-swap request")
						w.WriteHeader(400)
						return
					}
					if tc.write != 200 {
						w.WriteHeader(409)
						return
					}
					decoded, err := base64.StdEncoding.DecodeString(body["content"])
					if err != nil {
						t.Error(err)
						w.WriteHeader(400)
						return
					}
					stored = string(decoded)
				default:
					w.WriteHeader(404)
				}
			}))
			_, err := syncMirror(t.Context(), server.Client(), server.URL+"/official", server.URL+"/mirror", "main", "fixture", tc.check)
			server.Close()
			if (err != nil) != tc.fail || (puts == 1) != (tc.write != 0) || puts > 1 {
				t.Fatalf("PUT calls=%d, error=%v", puts, err)
			}
			if tc.write == 200 {
				want, _ := torfeed.Parse(tc.list)
				got, err := torfeed.Parse(stored)
				if err != nil || !maps.Equal(got, want) || torfeed.SnapshotTime(stored).IsZero() {
					t.Fatalf("mirror content does not match the validated list: %v", err)
				}
			} else if stored != current {
				t.Fatal("last successful mirror file changed")
			}
		})
	}
}
