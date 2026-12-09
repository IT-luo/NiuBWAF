package proxy

import (
	"encoding/hex"
	"testing"

	"niubwaf/internal/store"
)

func TestRequestIDFormat(t *testing.T) {
	id := newRequestID()
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 6 || hex.EncodeToString(raw) != id {
		t.Fatalf("unexpected request ID format: %q", id)
	}
}

func BenchmarkRequestID(b *testing.B) {
	var id string
	b.Run("baseline", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			id = store.RandToken()[:12]
		}
	})
	b.Run("optimized", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			id = newRequestID()
		}
	})
	_ = id
}
