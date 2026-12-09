package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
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

func uvHash(key []byte, hour int64, ip string) uint64 {
	mac := hmac.New(sha256.New, key)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(hour))
	mac.Write(buf[:])
	mac.Write([]byte(ip))
	return binary.BigEndian.Uint64(mac.Sum(nil))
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
