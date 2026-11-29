package installstats

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"math/bits"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const (
	ReportPath      = "/v1/installations"
	SummaryPath     = "/stats/installations.json"
	credentialBytes = 32
	precision       = 14
	registers       = 1 << precision
	stateVersion    = 1
	writeRate       = 64
)

// Collector persists only HyperLogLog registers and its collector-wide hash
// key. No received credential or request metadata is kept in the state file.
type Collector struct {
	path      string
	writeKey  [sha256.Size]byte
	routes    *http.ServeMux
	writeSlot chan struct{}

	state  [1 + sha256.Size + registers]byte
	total  atomic.Uint64
	window time.Time
	writes int
}

func OpenCollector(path, token string) (*Collector, error) {
	if !validToken(token) {
		return nil, errors.New("write token must contain 32–512 printable ASCII characters without spaces")
	}
	c := &Collector{path: path, writeKey: sha256.Sum256([]byte(token)), routes: http.NewServeMux(), writeSlot: make(chan struct{}, 1)}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(data) != len(c.state) || data[0] != stateVersion {
			return nil, errors.New("invalid installation statistics state")
		}
		for _, rank := range data[1+sha256.Size:] {
			if rank > 65-precision {
				return nil, errors.New("invalid register in installation statistics state")
			}
		}
		copy(c.state[:], data)
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		c.state[0] = stateVersion
		rand.Read(c.state[1 : 1+sha256.Size])
		if err := createFile(path, c.state[:]); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	c.total.Store(estimate(c.state[1+sha256.Size:]))
	c.routes.HandleFunc("POST "+ReportPath, c.report)
	c.routes.HandleFunc("GET "+SummaryPath, c.summary)
	return c, nil
}

func validToken(token string) bool {
	if len(token) < 32 || len(token) > 512 {
		return false
	}
	for _, char := range token {
		if char < '!' || char > '~' {
			return false
		}
	}
	return true
}

func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	c.routes.ServeHTTP(w, r)
}

func (c *Collector) report(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	key := sha256.Sum256([]byte(token))
	if !ok || subtle.ConstantTimeCompare(key[:], c.writeKey[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" ||
		(r.ContentLength >= 0 && r.ContentLength != credentialBytes) {
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, credentialBytes))
	if err != nil || len(data) != credentialBytes {
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}
	select {
	case c.writeSlot <- struct{}{}:
		defer func() { <-c.writeSlot }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "try again later", http.StatusTooManyRequests)
		return
	}
	if now := time.Now(); c.window.IsZero() || now.Sub(c.window) >= time.Second {
		c.window, c.writes = now, 0
	}
	if c.writes == writeRate {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "try again later", http.StatusTooManyRequests)
		return
	}
	c.writes++
	if err := c.add(data); err != nil {
		log.Printf("装机统计汇总保存失败: %v", err)
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *Collector) add(data []byte) error {
	// report holds the writer slot. Readers use the last committed total.
	digest := hmac.New(sha256.New, c.state[1:1+sha256.Size])
	digest.Write(data)
	hash := binary.BigEndian.Uint64(digest.Sum(nil))
	index := 1 + sha256.Size + int(hash>>(64-precision))
	rank := byte(min(bits.LeadingZeros64(hash<<precision)+1, 65-precision))
	previous := c.state[index]
	if rank <= previous {
		return nil
	}
	c.state[index] = rank
	if err := replaceFile(c.path, c.state[:]); err != nil {
		c.state[index] = previous
		return err
	}
	c.total.Store(estimate(c.state[1+sha256.Size:]))
	return nil
}

func (c *Collector) summary(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	json.NewEncoder(w).Encode(struct {
		Installations uint64 `json:"installations"`
	}{c.total.Load()})
}

func estimate(buckets []byte) uint64 {
	var inverseSum float64
	var empty int
	for _, rank := range buckets {
		inverseSum += math.Ldexp(1, -int(rank))
		if rank == 0 {
			empty++
		}
	}
	m := float64(len(buckets))
	alpha := 0.7213 / (1 + 1.079/m)
	value := alpha * m * m / inverseSum
	if value <= 2.5*m && empty > 0 {
		value = m * math.Log(m/float64(empty))
	}
	return uint64(math.Round(value))
}
