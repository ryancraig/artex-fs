package server

import (
	"context"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// LogLine is one backend log entry returned by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 before DB insert
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // first [tag] prefix if present
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

// logSinkT sends standard log lines to stderr, a ring buffer, and SSE streams.
type logSinkT struct {
	mu   sync.Mutex
	ring []LogLine
	cap  int
	seq  int64
	subs map[chan LogLine]struct{}
	out  io.Writer

	dbOnce sync.Once
	dbCh   chan dbWriteReq
}

type logSubscription struct {
	Events <-chan LogLine
	sink   *logSinkT
	ch     chan LogLine
	once   sync.Once
}

func (sub *logSubscription) Close() {
	assert.That(sub != nil && sub.sink != nil, "log subscription must be valid")
	sub.once.Do(func() {
		sub.sink.mu.Lock()
		delete(sub.sink.subs, sub.ch)
		sub.sink.mu.Unlock()
		close(sub.ch)
	})
	assert.That(sub.ch != nil, "log subscription channel must be non-nil")
}

func newLogSink() *logSinkT {
	s := &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}
	assert.That(s.cap > 0 && s.out != nil, "log sink capacity and output must be valid")
	return s
}

func activeLogSink() *logSinkT {
	if s, ok := log.Writer().(*logSinkT); ok && s != nil {
		return s
	}
	return newLogSink()
}

// StartLogCapture sends standard log output through the in-memory sink and stderr.
func StartLogCapture() {
	sink := newLogSink()
	assert.That(sink != nil, "log sink must not be nil")
	log.SetOutput(sink)
	assert.That(log.Writer() == sink, "log writer must be set to sink")
}

func (s *logSinkT) restoreRecentLogs(pg *db.DB) {
	assert.That(s != nil && pg != nil, "log sink and database must not be nil")
	logs, err := pg.RecentLogs(100)
	if err != nil || len(logs) == 0 {
		return
	}
	s.mu.Lock()
	restored := make([]LogLine, 0, len(logs))
	for _, l := range logs {
		s.seq++
		restored = append(restored, LogLine{
			Seq:   s.seq,
			DBID:  l.ID,
			TS:    l.CreatedAt.Format(time.RFC3339),
			Level: l.Level,
			Tag:   l.Tag,
			Text:  l.Text,
		})
	}
	s.ring = append(restored, s.ring...)
	if len(s.ring) > s.cap {
		s.ring = s.ring[len(s.ring)-s.cap:]
	}
	s.mu.Unlock()
	assert.That(len(s.ring) <= s.cap, "ring buffer must stay within capacity")
}

func (s *logSinkT) runLogDBWriter(ctx context.Context, pg *db.DB, ch <-chan dbWriteReq) {
	assert.That(s != nil && ctx != nil && pg != nil, "log db writer inputs must be valid")
	for ctx.Err() == nil {
		select {
		case req, ok := <-ch:
			if !ok {
				return
			}
			id, err := pg.InsertLog(req.ll.Level, req.ll.Tag, req.ll.Text)
			if err != nil {
				if _, wErr := os.Stderr.WriteString("[logsink] db write: " + err.Error() + "\n"); wErr != nil {
					return
				}
				continue
			}
			s.stampDBID(req.seq, id)
		case <-ctx.Done():
			return
		}
	}
	assert.That(ctx.Err() != nil, "log db writer exited while context active")
}

func (s *logSinkT) stampDBID(seq, id int64) {
	assert.That(s != nil, "log sink must not be nil")
	s.mu.Lock()
	for i := range s.ring {
		if s.ring[i].Seq == seq {
			s.ring[i].DBID = id
			break
		}
	}
	s.mu.Unlock()
	assert.That(id >= 0, "stamped db id must be non-negative")
}

// SetDB attaches a database to the sink one time, loads recent history, and
// starts the background DB writer.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	assert.That(s != nil && ctx != nil, "log sink and context must not be nil")
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan dbWriteReq, 2000)
		s.mu.Lock()
		s.dbCh = ch
		s.mu.Unlock()
		s.restoreRecentLogs(pg)
		go s.runLogDBWriter(ctx, pg, ch)
	})
	assert.That(pg != nil, "log sink db wiring complete")
}

// Write implements io.Writer for the standard log package.
func (s *logSinkT) Write(p []byte) (int, error) {
	assert.That(s != nil && s.out != nil, "log sink output must not be nil")
	if _, err := s.out.Write(p); err != nil {
		return 0, err
	}
	line := strings.TrimRight(string(p), "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	assert.That(len(line) <= len(p), "trimmed line must not be longer than the input")
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	assert.That(s != nil, "log sink must not be nil")
	s.mu.Lock()
	s.seq++
	l.Seq = s.seq
	s.ring = append(s.ring, l)
	if len(s.ring) > s.cap {
		s.ring = s.ring[len(s.ring)-s.cap:]
	}
	ch := s.dbCh
	subs := make([]chan LogLine, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
		}
	}
	for _, sub := range subs {
		select {
		case sub <- l:
		default:
		}
	}
	assert.That(l.Seq > 0, "log sequence must be positive")
}

// recent returns ring lines with Seq > since up to limit, and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	assert.That(s != nil, "log sink must not be nil")
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	for _, l := range s.ring {
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	assert.That(len(lines) <= limit, "returned lines must not exceed limit")
	return lines, cursor
}

func (s *logSinkT) subscribe() *logSubscription {
	assert.That(s != nil, "log sink must not be nil")
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	sub := &logSubscription{Events: ch, sink: s, ch: ch}
	assert.That(sub.Events != nil, "log subscription channel must not be nil")
	return sub
}

// parseLog extracts level and [tag] from a standard log line.
func parseLog(line string) LogLine {
	msg := line
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	for _, k := range []string{"fatal", "panic", "error", "err:", "failed", "failure", "dropped", "discarded", "rejected", "refused", "denied", "unreachable", "失败", "丢弃", "拒绝", "✕", "不可达"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "禁用", "skip", "stopped", "⚠", "retry", "retries", "retrying", "重试"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	return "info"
}
