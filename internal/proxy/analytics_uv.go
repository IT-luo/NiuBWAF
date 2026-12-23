package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math"
	"math/bits"
)

// Adaptive distinct sampling. At level n keep hashes with n leading zeroes.
// All writers use the same hour domain and can union at the coarsest level.
const uvSampleLimit = 2048

type uvSample struct {
	Level  uint8    `json:"level,omitempty"`
	Hashes []uint64 `json:"hashes,omitempty"`
}

type uvSet struct {
	level uint8
	ips   map[uint64]struct{}
}

type uvHasher struct {
	mac hash.Hash
	buf [sha256.Size]byte
}

func (h *uvHasher) sum(domain int64, ip string) uint64 {
	h.mac.Reset()
	binary.BigEndian.PutUint64(h.buf[:], uint64(domain))
	h.mac.Write(h.buf[:8])
	h.mac.Write([]byte(ip))
	return binary.BigEndian.Uint64(h.mac.Sum(h.buf[:0]))
}

func uvHash(key []byte, hour int64, ip string) uint64 {
	h := uvHasher{mac: hmac.New(sha256.New, key)}
	return h.sum(hour, ip)
}

// Reuse the keyed HMAC state within one deployment. Nonnegative domains
// remain compatible with existing hourly samples; -1 feeds only HLL ranks.
func (a *Analytics) visitorHashes(hour int64, ip string) (uint64, uint64) {
	h, _ := a.uvHashers.Get().(*uvHasher)
	if h == nil {
		h = &uvHasher{mac: hmac.New(sha256.New, a.uvKey)}
	}
	hourly, period := h.sum(hour, ip), h.sum(-1, ip)
	a.uvHashers.Put(h)
	return hourly, period
}

func (s *uvSet) reduce(level uint8) {
	s.level = level
	for h := range s.ips {
		if bits.LeadingZeros64(h) < int(level) {
			delete(s.ips, h)
		}
	}
}

func (s *uvSet) add(h uint64) {
	if bits.LeadingZeros64(h) < int(s.level) {
		return
	}
	if s.ips == nil {
		s.ips = make(map[uint64]struct{})
	}
	s.ips[h] = struct{}{}
	for len(s.ips) > uvSampleLimit {
		s.reduce(s.level + 1)
	}
}

func (s *uvSet) count() int64 { return int64(len(s.ips)) << s.level }

func (s *uvSet) sample() *uvSample {
	if s.ips == nil {
		return nil
	}
	p := &uvSample{Level: s.level, Hashes: make([]uint64, 0, len(s.ips))}
	for h := range s.ips {
		p.Hashes = append(p.Hashes, h)
	}
	return p
}

func (s *uvSet) merge(p *uvSample) {
	if p.Level > s.level {
		s.reduce(p.Level)
	}
	for _, h := range p.Hashes {
		s.add(h)
	}
}

// HyperLogLog for cross-hour unions. Only the maximum rank in each register
// survives a request, so no stable visitor identifiers go into checkpoints.
const periodPrecision = 12
const periodRegisters = 1 << periodPrecision

type periodUV []byte

func (r periodUV) add(hash uint64) {
	index := hash & (periodRegisters - 1)
	rank := min(bits.LeadingZeros64(hash), 64-periodPrecision) + 1
	r[index] = max(r[index], byte(rank))
}

func (r periodUV) merge(other periodUV) {
	for i, rank := range other {
		r[i] = max(r[i], rank)
	}
}

func (r periodUV) count() int64 {
	const m = float64(periodRegisters)
	const alpha = 0.7213 / (1 + 1.079/m)
	var sum, empty float64
	for _, rank := range r {
		sum += math.Ldexp(1, -int(rank))
		if rank == 0 {
			empty++
		}
	}
	estimate := alpha * m * m / sum
	// Linear counting avoids the small-cardinality bias of the raw estimator.
	if estimate <= 2.5*m && empty > 0 {
		estimate = m * math.Log(m/empty)
	}
	return int64(math.Round(estimate))
}
