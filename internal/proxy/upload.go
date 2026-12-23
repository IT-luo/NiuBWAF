package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"os"
	"sync"
	"time"

	"niubwaf/internal/engine"
	"niubwaf/internal/store"
)

// An inspected body stays available for retries until an origin response is
// accepted. An outgoing transport may still be reading when headers arrive.
type inspectedBody struct {
	mu      sync.Mutex
	data    []byte
	file    *os.File
	size    int64
	readers int
	done    bool
	release func()
}

func (b *inspectedBody) open() (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done {
		return nil, errors.New("inspected request body is no longer available")
	}
	b.readers++
	var reader io.Reader = bytes.NewReader(b.data)
	if b.file != nil {
		reader = io.NewSectionReader(b.file, 0, b.size)
	}
	return &inspectedBodyReader{body: b, reader: reader}, nil
}

func (b *inspectedBody) finish() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.done = true
	b.releaseIfIdle()
}

func (b *inspectedBody) releaseIfIdle() {
	if b.done && b.readers == 0 && b.release != nil {
		b.data = nil
		if b.file != nil {
			b.file.Close()
			os.Remove(b.file.Name())
			b.file = nil
		}
		b.release()
		b.release = nil
	}
}

type inspectedBodyReader struct {
	body   *inspectedBody
	reader io.Reader
}

func (r *inspectedBodyReader) Read(p []byte) (int, error) {
	r.body.mu.Lock()
	defer r.body.mu.Unlock()
	if r.reader == nil {
		return 0, io.ErrClosedPipe
	}
	return r.reader.Read(p)
}

func (r *inspectedBodyReader) Close() error {
	r.body.mu.Lock()
	defer r.body.mu.Unlock()
	if r.reader != nil {
		r.reader = nil
		r.body.readers--
		r.body.releaseIfIdle()
	}
	return nil
}

const (
	uploadBodyBudget     int64 = engine.MaxUploadBodyMiB << 20
	bufferedUploadBudget int64 = 128 << 20
	bufferedUploadLimit  int64 = 64 << 20
	uploadReadTimeout          = 15 * time.Minute
)

func uploadBoundary(header string) string {
	mediaType, params, err := mime.ParseMediaType(header)
	if err != nil || mediaType != "multipart/form-data" {
		return ""
	}
	return params["boundary"]
}

// Read through MaxBytesReader even for unknown lengths. Keep the spool alive
// until the transport closes its last reader, including early origin replies.
func (b *inspectedBody) spool(src io.Reader, declared int64) error {
	f, err := os.CreateTemp("", "niubwaf-upload-*")
	if err != nil {
		return err
	}
	b.file = f
	b.size, err = io.Copy(f, src)
	if err != nil {
		return err
	}
	if declared >= 0 && b.size != declared {
		return io.ErrUnexpectedEOF
	}
	b.data = make([]byte, min(b.size, 64<<10))
	_, err = f.ReadAt(b.data, 0)
	return err
}

// Coraza streams file parts but materializes regular form fields. Bound the
// latter before offering the extended limit to a large multipart request.
func checkUploadParts(body io.Reader, boundary string) error {
	parts := multipart.NewReader(body, boundary)
	remaining := int64(1 << 20)
	headerBytes := 0
	for count := 0; ; count++ {
		part, err := parts.NextPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if count >= 1000 {
			return multipart.ErrMessageTooLarge
		}
		for name, values := range part.Header {
			for _, value := range values {
				headerBytes += len(name) + len(value)
			}
		}
		if headerBytes > 1<<20 {
			return multipart.ErrMessageTooLarge
		}
		if part.FileName() == "" {
			n, err := io.Copy(io.Discard, io.LimitReader(part, remaining+1))
			if err != nil {
				return err
			}
			remaining -= n
			if remaining < 0 {
				return multipart.ErrMessageTooLarge
			}
		} else if _, err := io.Copy(io.Discard, part); err != nil {
			return err
		}
	}
}

func uploadStorageError(err error) bool {
	var pathErr *os.PathError
	return errors.As(err, &pathErr)
}

func uploadLimitMessage(limit int64) string {
	if limit%(1<<20) == 0 {
		return fmt.Sprintf("请求体超过完整检测上限（%d MiB，含表单字段）", limit>>20)
	}
	return fmt.Sprintf("请求体超过完整检测上限（%d 字节）", limit)
}

type uploadRoute struct {
	method string
	path   string
}

type uploadRouteKey struct {
	siteID int64
	route  uploadRoute
}

// 大请求的额度贯穿读取、检测和回源。重载站点配置时仍保留在途请求的额度。
type uploadBudget struct {
	mu       sync.Mutex
	routes   map[uploadRouteKey]int
	active   int
	bytes    int64
	buffered int64
}

func (b *uploadBudget) acquire(key uploadRouteKey, policy store.UploadPolicy, size int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active >= store.MaxUploadConcurrency || b.bytes+size > uploadBodyBudget || b.routes[key] >= policy.MaxConcurrent {
		return false
	}
	if size <= bufferedUploadLimit && b.buffered+size > bufferedUploadBudget {
		return false
	}
	if b.routes == nil {
		b.routes = make(map[uploadRouteKey]int)
	}
	b.active++
	b.bytes += size
	if size <= bufferedUploadLimit {
		b.buffered += size
	}
	b.routes[key]++
	return true
}

func (b *uploadBudget) release(key uploadRouteKey, size int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.active--
	b.bytes -= size
	if size <= bufferedUploadLimit {
		b.buffered -= size
	}
	if b.routes[key] == 1 {
		delete(b.routes, key)
	} else {
		b.routes[key]--
	}
}

func readRequestBody(reader io.Reader, size int64, largeUpload bool) ([]byte, error) {
	if largeUpload {
		return readUploadBody(reader, size)
	}
	if size < 1<<10 || size > 4<<10 {
		return io.ReadAll(reader)
	}
	// Small requests with a declared size can avoid repeated buffer growth.
	// Wait for actual bytes and keep reading through the caller's limit to EOF.
	var prefix [bytes.MinRead]byte
	n, err := reader.Read(prefix[:])
	if err == io.EOF {
		return prefix[:n], nil
	}
	if err != nil {
		return prefix[:n], err
	}
	if n == 0 {
		return io.ReadAll(reader)
	}
	var buffer bytes.Buffer
	buffer.Grow(int(size) + bytes.MinRead)
	buffer.Write(prefix[:n])
	_, err = buffer.ReadFrom(reader)
	return buffer.Bytes(), err
}

func readUploadBody(reader io.Reader, size int64) ([]byte, error) {
	if size < 0 {
		return io.ReadAll(reader)
	}
	var buffer bytes.Buffer
	buffer.Grow(int(size) + bytes.MinRead)
	_, err := buffer.ReadFrom(reader)
	return buffer.Bytes(), err
}
