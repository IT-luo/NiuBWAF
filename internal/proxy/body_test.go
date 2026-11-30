package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"testing/iotest"

	"niubwaf/internal/store"
)

func TestReadRequestBodyPreservesBytesAndErrors(t *testing.T) {
	content := bytes.Repeat([]byte("a"), 2435)
	for _, declared := range []int64{-1, 1024, 2435, 4096, 16 << 10} {
		body, err := readRequestBody(bytes.NewReader(content), declared, false)
		if err != nil || !bytes.Equal(body, content) {
			t.Fatalf("declared=%d, bytes=%d, err=%v", declared, len(body), err)
		}
	}
	bounded := http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(content)), 2048)
	_, err := readRequestBody(bounded, 2048, false)
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != 2048 {
		t.Fatalf("expected original size limit error, got %v", err)
	}
	truncated := io.MultiReader(bytes.NewReader(content[:800]), iotest.ErrReader(io.ErrUnexpectedEOF))
	if _, err := readRequestBody(truncated, 2435, false); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected the truncated input error, got %v", err)
	}
}

func BenchmarkReadSmallRequestBody(b *testing.B) {
	body := bytes.Repeat([]byte("a"), 2435)
	for _, method := range []struct {
		name string
		read func(io.Reader) ([]byte, error)
	}{
		{"ReadAll", io.ReadAll},
		{"Sized", func(r io.Reader) ([]byte, error) { return readRequestBody(r, int64(len(body)), false) }},
	} {
		b.Run(method.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				reader := http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(body)), 16<<10)
				buf, err := method.read(reader)
				if err != nil || len(buf) != len(body) {
					b.Fatalf("bytes=%d, err=%v", len(buf), err)
				}
			}
		})
	}
}

func TestBodyInspectLimit(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "body.db"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	defer st.Close()
	p := &Proxy{Store: st}

	// 未配置 → 默认 2MB
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("默认上限应为 2MB, got %d", got)
	}
	// 合法设置生效
	st.SetSetting("body_inspect_kb", "4096")
	if got := p.bodyInspectLimit(); got != 4096<<10 {
		t.Fatalf("应采纳设置 4096KB, got %d", got)
	}
	// 非法/非正数 → 回退默认
	st.SetSetting("body_inspect_kb", "abc")
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("非数字应回退默认, got %d", got)
	}
	st.SetSetting("body_inspect_kb", "0")
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("0 应回退默认, got %d", got)
	}
	st.SetSetting("body_inspect_kb", "-5")
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("负数应回退默认, got %d", got)
	}
}
