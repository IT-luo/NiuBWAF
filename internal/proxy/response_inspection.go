package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/net/html/charset"

	"niubwaf/internal/engine"
	"niubwaf/internal/metrics"
)

// errResponseInspectionBlocked tells ReverseProxy to close the upstream body
// without forwarding any of its headers, including on an upgrade handshake.
var errResponseInspectionBlocked = errors.New("response blocked by WAF")

const responseBufferBudget int64 = 64 << 20

var errResponseBudget = errors.New("response buffering budget exhausted")

type responseReservation struct {
	proxy *Proxy
	bytes int64
}

func (p *Proxy) reserveResponseBuffer(bytes int64) (*responseReservation, error) {
	if p.responseBytes.Add(bytes) > responseBufferBudget {
		p.responseBytes.Add(-bytes)
		return nil, errResponseBudget
	}
	return &responseReservation{proxy: p, bytes: bytes}, nil
}

func (r *responseReservation) shrink(bytes int64) {
	r.proxy.responseBytes.Add(bytes - r.bytes)
	r.bytes = bytes
}

// A buffered prefix is released as soon as it is consumed, even when
// forwarding the remaining upstream stream takes longer.
type bufferedResponseBody struct {
	tail   io.ReadCloser
	budget *responseReservation
	mu     sync.Mutex
	prefix []byte
	close  sync.Once
	err    error
}

func (b *bufferedResponseBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if len(b.prefix) != 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		if len(b.prefix) == 0 {
			b.releasePrefix()
		}
		b.mu.Unlock()
		return n, nil
	}
	b.mu.Unlock()
	return b.tail.Read(p)
}

func (b *bufferedResponseBody) Close() error {
	b.close.Do(func() {
		b.mu.Lock()
		b.releasePrefix()
		b.mu.Unlock()
		b.err = b.tail.Close()
	})
	return b.err
}

func (b *bufferedResponseBody) releasePrefix() {
	b.prefix = nil
	if b.budget != nil {
		b.budget.shrink(0)
		b.budget = nil
	}
}

func responseMediaType(headers http.Header) string {
	values := headers.Values("Content-Type")
	if len(values) != 1 {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil {
		return ""
	}
	return mediaType
}

// responseBodyInspectionSkip reports why only the response headers are inspected.
func responseBodyInspectionSkip(method string, resp *http.Response, mediaType, encoding string) string {
	switch {
	case resp.StatusCode == http.StatusSwitchingProtocols || mediaType == "text/event-stream":
		return "stream"
	case method == http.MethodHead || resp.Body == nil || resp.ContentLength == 0 ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified:
		return "no_body"
	case resp.StatusCode == http.StatusPartialContent || resp.Header.Get("Content-Range") != "":
		return "range"
	}
	switch mediaType {
	case "text/plain", "text/html", "text/xml", "application/xml", "application/json":
	default:
		if !strings.HasPrefix(mediaType, "application/") || !strings.HasSuffix(mediaType, "+json") {
			return "media_type"
		}
	}
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
		return "encoding"
	}
	return ""
}

// readResponseInspectionBody bounds both compressed input and decoded output.
// Replay the original wire prefix so successful responses keep their bytes,
// content encoding, length, and remaining stream.
func readResponseInspectionBody(resp *http.Response, encoding string, limit int, budget *responseReservation) ([]byte, string, error) {
	inputLimit := limit
	if encoding == "gzip" {
		inputLimit = max(limit+1024, 32<<10)
	}
	original := resp.Body
	wire, err := io.ReadAll(io.LimitReader(original, int64(inputLimit)+1))
	if err != nil {
		budget.shrink(0)
		return nil, "read_error", err
	}
	resp.Body = &bufferedResponseBody{tail: original, budget: budget, prefix: wire}
	partialInput := len(wire) > inputLimit
	if encoding != "gzip" {
		if partialInput {
			return wire[:limit], "partial", nil
		}
		return wire, "complete", nil
	}

	reader, err := gzip.NewReader(bytes.NewReader(wire))
	if err != nil {
		if partialInput && errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, "partial", nil
		}
		return nil, "decode_error", nil
	}
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil && !(partialInput && errors.Is(err, io.ErrUnexpectedEOF)) {
		return decoded[:min(len(decoded), limit)], "decode_error", nil
	}
	if partialInput || len(decoded) > limit {
		return decoded[:min(len(decoded), limit)], "partial", nil
	}
	return decoded, "complete", nil
}

func (p *Proxy) inspectUpstreamResponse(r *http.Request, site *cachedSite, req *engine.RequestInfo, resp *http.Response) (engine.Result, error) {
	mediaType := responseMediaType(resp.Header)
	encoding := strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ",")))
	coverage := responseBodyInspectionSkip(r.Method, resp, mediaType, encoding)
	headers := resp.Header
	var readBody func() ([]byte, error)
	var readErr error
	if coverage == "" {
		// Coraza compares the MIME type literally. Normalize its input while
		// retaining Content-Type parameters and all of the upstream wire headers.
		rawType, params, hasParams := strings.Cut(headers.Get("Content-Type"), ";")
		if rawType != mediaType {
			headers = headers.Clone()
			if hasParams {
				params = ";" + params
			}
			headers.Set("Content-Type", mediaType+params)
		}
		coverage = "engine_error"
		readBody = func() ([]byte, error) {
			var body []byte
			limit := p.engineFor(site).ScanLimit()
			// Account for the wire prefix, decompression, charset conversion
			// and the inspection engine's copy of the decoded body.
			budget, err := p.reserveResponseBuffer(6 * int64(max(limit, 32<<10)+1024))
			if err != nil {
				coverage, readErr = "budget", err
				return nil, err
			}
			body, coverage, readErr = readResponseInspectionBody(resp, encoding, limit, budget)
			if readErr == nil && mediaType == "text/html" && len(body) != 0 {
				codec, name, _ := charset.DetermineEncoding(body, resp.Header.Get("Content-Type"))
				if name == "utf-16le" || name == "utf-16be" {
					decoded, err := codec.NewDecoder().Bytes(body)
					if err != nil {
						coverage = "decode_error"
						return nil, nil
					}
					if len(decoded) > limit {
						coverage = "partial"
						decoded = decoded[:limit]
					}
					body = decoded
				}
			}
			return body, readErr
		}
	}
	result, err := p.engineFor(site).DetectResponse(site.WAFMode, site.excl, req, resp.StatusCode, headers, readBody)
	if body, ok := resp.Body.(*bufferedResponseBody); ok {
		body.budget.shrink(int64(cap(body.prefix)))
	}
	switch {
	case result.Blocked:
		coverage = "blocked"
	case errors.Is(readErr, errResponseBudget):
		coverage = "budget"
	case readErr != nil:
		coverage = "read_error"
	case err != nil:
		coverage = "engine_error"
	}
	metrics.Default.IncResponseInspection(coverage)
	return result, readErr
}

func (p *Proxy) injectDynamicResponse(resp *http.Response, r *http.Request, ip string, siteID int64) (string, error) {
	const limit = 5 << 20
	if responseMediaType(resp.Header) != "text/html" {
		return "", nil
	}
	if reason := responseBodyInspectionSkip(r.Method, resp, "text/html", ""); reason != "" {
		return reason, nil
	}
	if encoding := strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ",")); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return "encoding", nil
	}
	if resp.ContentLength > limit {
		return "size", nil
	}
	bufferLimit := int64(limit)
	if resp.ContentLength > 0 {
		bufferLimit = min(bufferLimit, resp.ContentLength)
	}
	budget, err := p.reserveResponseBuffer(4*(bufferLimit+1) + (32 << 10))
	if err != nil {
		return "budget", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, bufferLimit+1))
	if err != nil {
		budget.shrink(0)
		return "read_error", err
	}
	if int64(len(body)) > bufferLimit {
		budget.shrink(int64(cap(body)))
		resp.Body = &bufferedResponseBody{tail: resp.Body, budget: budget, prefix: body}
		return "size", nil
	}
	modified := p.injectDynamic(body, resp.Header.Get("Content-Type"), ip, siteID)
	original := resp.Body
	budget.shrink(int64(cap(modified)))
	resp.Body = &bufferedResponseBody{tail: http.NoBody, budget: budget, prefix: modified}
	original.Close()
	if len(modified) == len(body) {
		return "unavailable", nil
	}
	for _, name := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "Accept-Ranges"} {
		resp.Header.Del(name)
		resp.Trailer.Del(name)
	}
	resp.Header.Set("Cache-Control", "no-store")
	resp.ContentLength = int64(len(modified))
	resp.Header.Set("Content-Length", fmt.Sprint(len(modified)))
	return "", nil
}
