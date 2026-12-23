package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func BenchmarkDetectEqualSizeJSON(b *testing.B) {
	waf, err := New()
	if err != nil {
		b.Fatal(err)
	}
	items := make([]map[string]any, 24)
	for i := range items {
		items[i] = map[string]any{
			"sku": fmt.Sprintf("ITEM-%03d", i+1), "name": "Notebook and stationery kit",
			"category": "office", "quantity": i%3 + 1, "price": 200 + i,
		}
	}
	catalog, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		b.Fatal(err)
	}
	const singleFormat = `{"sample":"%s"}`
	padding := len(catalog) - len(fmt.Sprintf(singleFormat, ""))
	single := []byte(fmt.Sprintf(singleFormat, strings.Repeat("a", padding)))
	for _, fixture := range []struct {
		name string
		body []byte
	}{
		{"SingleField", single},
		{"Catalog24", catalog},
	} {
		b.Run(fixture.name, func(b *testing.B) {
			request := &RequestInfo{ClientIP: "192.0.2.1", ServerIP: "127.0.0.1",
				Method: http.MethodPost, URL: "/api/test", Proto: "HTTP/1.1",
				Headers: http.Header{"Host": {"bench.test"}, "User-Agent": {"Mozilla/5.0 fixture"},
					"Content-Type": {"application/json"}, "Content-Length": {fmt.Sprint(len(fixture.body))}},
				Body: fixture.body}
			b.SetBytes(int64(len(fixture.body)))
			b.ReportAllocs()
			for b.Loop() {
				if result := waf.Detect("balanced", nil, request); result.Blocked || result.LogOnly {
					b.Fatalf("valid fixture unexpectedly matched: %+v", result)
				}
			}
		})
	}
}

func BenchmarkDetectLargeCatalog(b *testing.B) {
	waf, err := New()
	if err != nil {
		b.Fatal(err)
	}
	waf.SetScanLimit(1 << 20)
	items := make([]map[string]any, 128)
	description := strings.Repeat("Ceramic mugs and paper notebooks for the spring catalog. ", 72)[:4000]
	for i := range items {
		items[i] = map[string]any{"id": fmt.Sprintf("ITEM-%04d", i), "quantity": 2, "description": description}
	}
	body, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		b.Fatal(err)
	}
	req := &RequestInfo{ClientIP: "192.0.2.1", ServerIP: "127.0.0.1", Method: http.MethodPost, URL: "/api/catalog", Proto: "HTTP/1.1",
		Headers: http.Header{"Host": {"catalog.test"}, "Content-Type": {"application/json"}, "Content-Length": {fmt.Sprint(len(body))},
			"User-Agent": {"Mozilla/5.0 fixture"}, "Accept": {"application/json"}}, Body: body}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		if result := waf.Detect("balanced", nil, req); result.Blocked || result.LogOnly {
			b.Fatalf("valid catalog unexpectedly matched: %+v", result)
		}
	}
}
