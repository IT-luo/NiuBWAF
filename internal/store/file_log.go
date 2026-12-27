package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"niubwaf/internal/statefile"
)

const (
	logSegmentSize = 16 << 20
	logReadBlock   = 64 << 10
)

var errStopLogScan = errors.New("stop log scan")

type logSegment struct {
	name string
	id   int64
	size int64
}

type fileLog struct {
	dir     string
	quota   int64
	floor   int64
	durable bool
}

func openFileLog(dir string, quota int64) (fileLog, error) {
	l := fileLog{dir: dir, quota: quota}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return l, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return l, err
	}
	var pending []string
	for _, entry := range entries {
		suffix, ok := strings.CutPrefix(entry.Name(), ".segment-pending-")
		if ok && entry.Type().IsRegular() && suffix != "" && strings.Trim(suffix, "0123456789") == "" {
			pending = append(pending, entry.Name())
		}
	}
	if len(pending) == 0 {
		return l, nil
	}
	// Rotation holds the same lock through publication, including across workers.
	err = l.locked(func() error {
		for _, name := range pending {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	})
	return l, err
}

func (l fileLog) segmentNames() ([]logSegment, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, err
	}
	var segments []logSegment
	for _, entry := range entries {
		name := entry.Name()
		idText, ok := strings.CutSuffix(name, ".ndjson")
		if !ok || len(idText) != 19 || !entry.Type().IsRegular() {
			continue
		}
		id, err := strconv.ParseInt(idText, 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		segments = append(segments, logSegment{name: name, id: id})
	}
	return segments, nil
}

func (l fileLog) segments() ([]logSegment, error) {
	segments, err := l.segmentNames()
	if err != nil {
		return nil, err
	}
	existing := segments[:0]
	for _, segment := range segments {
		info, err := os.Stat(filepath.Join(l.dir, segment.name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		segment.size = info.Size()
		existing = append(existing, segment)
	}
	return existing, nil
}

// The lock covers ID allocation, append and removal. During a hot upgrade two
// workers can write concurrently, and audit collectors rely on increasing IDs.
func (l fileLog) locked(fn func() error) error {
	return withFileLock(filepath.Join(l.dir, ".lock"), fn)
}

func withFileLock(path string, fn func() error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockLogFile(f); err != nil {
		return err
	}
	return fn()
}

// append assigns JavaScript-safe IDs starting at the current Unix microsecond.
// The previous complete record provides the floor when the clock moves back.
func (l fileLog) append(count int, encode func(*json.Encoder, int, int64, string) error) error {
	return l.appendWithFloor(count, nil, encode)
}

// currentFloor is read under the file lock when a stream also writes to SQLite.
func (l fileLog) appendWithFloor(count int, currentFloor func() (int64, error), encode func(*json.Encoder, int, int64, string) error) error {
	if count == 0 {
		return nil
	}
	return l.locked(func() error {
		segments, err := l.segmentNames()
		if err != nil {
			return err
		}
		now := time.Now()
		id := max(now.UnixMicro(), l.floor+1)
		if currentFloor != nil {
			floor, err := currentFloor()
			if err != nil {
				return err
			}
			id = max(id, floor+1)
		}
		var last logSegment
		var end int64
		if len(segments) > 0 {
			last = segments[len(segments)-1]
			info, err := os.Stat(filepath.Join(l.dir, last.name))
			if err != nil {
				return err
			}
			last.size = info.Size()
			lastID, offset, err := l.lastEntry(last)
			if err != nil {
				return err
			}
			id = max(id, lastID+1, last.id+1)
			end = offset
		}

		var batch bytes.Buffer
		encoder := json.NewEncoder(&batch)
		stamp := now.Format(time.DateTime)
		for i := 0; i < count; i++ {
			if err := encode(encoder, i, id+int64(i), stamp); err != nil {
				return err
			}
			if batch.Len() > logSegmentSize {
				return fmt.Errorf("日志批次超过文件分段限制 (%d 字节)", logSegmentSize)
			}
		}
		rotate := last.name == "" || end+int64(batch.Len()) > logSegmentSize ||
			!time.UnixMicro(id).Truncate(time.Hour).Equal(time.UnixMicro(last.id).Truncate(time.Hour))
		if rotate {
			last = logSegment{name: fmt.Sprintf("%019d.ndjson", id), id: id}
			end = 0
		}
		if err := l.writeBatch(last, end, batch.Bytes(), rotate); err != nil {
			return err
		}
		if rotate {
			segments, err := l.segments()
			if err == nil && len(segments) > 0 {
				// Reserve space for the new segment to grow without checking
				// the size of every archived file on each append.
				latest := &segments[len(segments)-1]
				latest.size = max(latest.size, logSegmentSize)
				err = l.prune(segments, 0)
			}
			if err != nil {
				log.Printf("清理已轮转的日志失败: %v", err)
			}
		}
		return nil
	})
}

func (l fileLog) writeBatch(segment logSegment, end int64, data []byte, rotate bool) error {
	path := filepath.Join(l.dir, segment.name)
	if rotate && l.durable {
		pending, err := os.CreateTemp(l.dir, ".segment-pending-*")
		if err != nil {
			return err
		}
		defer os.Remove(pending.Name())
		_, err = pending.Write(data)
		if err == nil {
			err = pending.Sync()
		}
		if err := errors.Join(err, pending.Close()); err != nil {
			return err
		}
		return statefile.Publish(pending.Name(), path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if end != segment.size {
		if err := f.Truncate(end); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	if _, err := f.WriteAt(data, end); err != nil {
		return errors.Join(err, f.Truncate(end), f.Close())
	}
	if l.durable {
		if err := f.Sync(); err != nil {
			return errors.Join(err, f.Truncate(end), f.Sync(), f.Close())
		}
	}
	return f.Close()
}

func (l fileLog) forward(segment logSegment, visit func([]byte) error) error {
	return l.forwardFrom(segment, 0, visit)
}

func (l fileLog) forwardFrom(segment logSegment, start int64, visit func([]byte) error) error {
	if start >= segment.size {
		return nil
	}
	f, err := openLogReader(filepath.Join(l.dir, segment.name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(io.NewSectionReader(f, start, segment.size-start), logReadBlock)
	for {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := visit(line); err != nil {
			return err
		}
	}
}

func (l fileLog) lastEntry(segment logSegment) (id, end int64, err error) {
	var last struct {
		ID int64 `json:"id"`
	}
	err = l.reverse(context.Background(), segment, func(data []byte, offset int64) error {
		if err := json.Unmarshal(data, &last); err != nil {
			return err
		}
		end = offset + int64(len(data)) + 1
		return errStopLogScan
	})
	return last.ID, end, err
}

// reverse reads completed lines from a segment from newest to oldest. Starting
// at the end avoids decoding the rest of the segment for recent-event queries.
func (l fileLog) reverse(ctx context.Context, segment logSegment, visit func([]byte, int64) error) error {
	f, err := openLogReader(filepath.Join(l.dir, segment.name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	var suffix []byte
	lastLine := true
	block := make([]byte, logReadBlock)
	for end := segment.size; end > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		start := max(0, end-logReadBlock)
		n, err := f.ReadAt(block[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		data := append(block[:n:n], suffix...)
		for {
			newline := bytes.LastIndexByte(data, '\n')
			if newline < 0 && start > 0 {
				break
			}
			line := data[newline+1:]
			if !lastLine && len(line) > 0 {
				if err := visit(line, start+int64(newline+1)); err != nil {
					if errors.Is(err, errStopLogScan) {
						return nil
					}
					return err
				}
			}
			lastLine = false
			if newline < 0 {
				break
			}
			data = data[:newline]
		}
		suffix = append(suffix[:0], data...)
		end = start
	}
	return nil
}

func scanLogFile[T any](ctx context.Context, l fileLog, since string, visit func(*T) error) error {
	segments, err := l.segments()
	if err != nil {
		return err
	}
	stopped := false
	for i := len(segments) - 1; i >= 0; i-- {
		// The next segment's start bounds the write time of this segment. One
		// second of slack covers events written by a batch with sequential IDs.
		if since != "" && i+1 < len(segments) && time.UnixMicro(segments[i+1].id).Local().Add(time.Second).Format(time.DateTime) < since {
			break
		}
		err := l.reverse(ctx, segments[i], func(data []byte, _ int64) error {
			var item T
			if err := json.Unmarshal(data, &item); err != nil {
				return err
			}
			err := visit(&item)
			stopped = errors.Is(err, errStopLogScan)
			return err
		})
		if err != nil || stopped {
			return err
		}
	}
	return nil
}

func (l fileLog) prune(segments []logSegment, before int64) error {
	var size int64
	for _, segment := range segments {
		size += segment.size
	}
	for i := 0; i+1 < len(segments); i++ {
		segment := segments[i]
		if size <= l.quota && segments[i+1].id > before {
			break
		}
		if err := os.Remove(filepath.Join(l.dir, segment.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		size -= segment.size
	}
	return nil
}

func (l fileLog) cleanup(before time.Time) error {
	return l.locked(func() error {
		segments, err := l.segments()
		if err != nil || len(segments) == 0 {
			return err
		}
		if err := l.prune(segments, before.UnixMicro()); err != nil {
			return err
		}
		// For an idle stream there may be no next segment to bound its age.
		last := filepath.Join(l.dir, segments[len(segments)-1].name)
		info, err := os.Stat(last)
		if err == nil && info.ModTime().Before(before) {
			err = os.Remove(last)
		}
		return err
	})
}
