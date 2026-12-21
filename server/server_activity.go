package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// activity returns the log of the worker steps (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	intentPtr := parseIntentParam(r.URL.Query().Get("intent"))
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	assert.That(t.Store != nil, "task store must not be nil")
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		intentText := "<nil>"
		if intentPtr != nil {
			intentText = strconv.FormatInt(*intentPtr, 10)
		}
		log.Printf("[activity] task=%s since=%s limit=%s intent=%s: %s", strconv.Quote(t.ID), strconv.FormatInt(since, 10), strconv.Itoa(limit), intentText, strconv.Quote(err.Error()))
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// parseIntentParam gives the intent id in the query value v, or nil when v is empty or not a number.
func parseIntentParam(v string) *int64 {
	if v == "" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. The Goal Agent and the Planner both use worker="planner" (the
// single Plan session). A Worker session is one intent, with its node id as the key.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; the caller gets MainSeg from the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore finds the store of a worker session in the current task and
// its direct sources. Planner/main always stay local. Inherited intent sessions
// are history that does not change, and they use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (store *db.ExplorationStore, sourceTaskID int64, err error) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			assert.That(source.Store != nil, "source store must not be nil")
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory gives one page of the activity history of a session, newest page first.
// The latest page (no ?before) opens a session. When the user scrolls up, ?before=<id>
// gets the older page. snapshot_cursor is the TASK-level max id at query time. The client
// opens the single task SSE at since=snapshot_cursor with it. So the history (id<=cursor)
// and the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	assert.That(filter.Main == (filter.MainSeg != nil), "a main session filter must name its segment")
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only the broadcaster of this task. Keep the SSE join cursor
	// local, also when the open worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %s", strconv.Quote(t.ID), strconv.Quote(sess), strconv.Quote(err.Error()))
		writeErr(w, 500, err.Error())
		return
	}
	items, hasMore, err := activityHistoryPage(store, sourceTaskID, filter, before, limit)
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%s limit=%s: %s", strconv.Quote(t.ID), strconv.Quote(sess), strconv.FormatInt(before, 10), strconv.Itoa(limit), strconv.Quote(err.Error()))
		writeErr(w, 500, err.Error())
		return
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// activityHistoryPage reads one history page from store. A page from a source task
// gets the source task id and the inherited mark on each row.
func activityHistoryPage(store *db.ExplorationStore, sourceTaskID int64, filter db.ActivitySessionFilter, before int64, limit int) (items []db.Activity, hasMore bool, err error) {
	assert.That(store != nil, "activity store must not be nil")
	if sourceTaskID <= 0 {
		return store.ActivityPage(filter, before, limit)
	}
	assert.That(filter.NodeID != nil, "a source session must name an intent")
	// A source session is readable only while the intent stays terminal. The
	// DB query also removes the model reasoning and cost rows from inherited data.
	items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	if err != nil {
		return nil, false, err
	}
	for i := range items {
		items[i].SourceTaskID = sourceTaskID
		items[i].Inherited = true
	}
	return items, hasMore, nil
}

// tokenStats returns the token usage (input/output/cache read/write) of each worker of a
// task: main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	assert.That(t.Store != nil, "task store must not be nil")
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := t.Store.TokenTotal() // whole-task total (all agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns the global token use of all tasks, added up for each calendar day
// (UTC), for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	assert.That(buckets != nil, "daily bucket list must not be nil")
	writeJSON(w, 200, buckets)
}

// conversationTokens returns the token summary of each conversation. The dashboard adds
// the chat (conversation) usage to its token stats for each profile and day. Without it,
// these stats count only the task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	assert.That(s.m.pg != nil, "database must not be nil")
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	sink := s.logs
	if sink == nil {
		sink = activeLogSink()
	}
	assert.That(sink != nil, "log sink must not be nil")
	lines, cursor := sink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// With no before value, return the most recent DB rows (as the ring restore does).
	var (
		rows []*db.Log
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	assert.That(len(items) == len(rows), "each log row must give one line")
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: it sends the history after
// ?since=<seq> again, then sends each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	setSSEHeaders(w)

	sink := s.logs
	if sink == nil {
		sink = activeLogSink()
	}
	assert.That(sink != nil, "log sink must not be nil")
	sub := sink.subscribe()
	defer sub.Close()
	lines, cursor := sink.recent(since, 1000)
	for _, l := range lines {
		if err := sendLogLine(w, flusher, l); err != nil {
			log.Printf("[logs/stream] write: %v", err)
			return
		}
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()
	tailLogs(r.Context(), w, flusher, sub.Events, since)
}

// tailLogs sends each new log line after since until the client goes away or the channel closes.
func tailLogs(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ch <-chan LogLine, since int64) {
	assert.That(ctx != nil && w != nil && flusher != nil, "context, writer, and flusher must not be nil")
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for ctx.Err() == nil {
		var err error
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			err = sendLogLine(w, flusher, l)
		case <-ping.C:
			err = writeSSE(w, flusher, ": ping\n\n")
		}
		if err != nil {
			log.Printf("[logs/stream] write: %v", err)
			return
		}
	}
}

// setSSEHeaders sets the response headers of a server-sent event stream.
func setSSEHeaders(w http.ResponseWriter) {
	assert.That(w != nil, "writer must not be nil")
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // tell the proxy not to buffer
}

// writeSSE writes one SSE frame and flushes it.
func writeSSE(w http.ResponseWriter, flusher http.Flusher, frame string) error {
	assert.That(w != nil && flusher != nil, "writer and flusher must not be nil")
	assert.That(frame != "", "SSE frame must not be empty")
	_, err := io.WriteString(w, frame)
	flusher.Flush()
	return err
}

// sendLogLine writes one log line as an SSE data frame.
func sendLogLine(w http.ResponseWriter, flusher http.Flusher, l LogLine) error {
	assert.That(w != nil && flusher != nil, "writer and flusher must not be nil")
	b, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("encode log line %d: %w", l.Seq, err)
	}
	return writeSSE(w, flusher, fmt.Sprintf("data: %s\n\n", b))
}

// sendActivity writes one activity as an SSE frame. The standard SSE id: line makes
// the browser send it back as Last-Event-ID on an automatic reconnect.
func sendActivity(w http.ResponseWriter, flusher http.Flusher, a db.Activity) error {
	assert.That(w != nil && flusher != nil, "writer and flusher must not be nil")
	b, err := json.Marshal(activityDTO(a))
	if err != nil {
		return fmt.Errorf("encode activity %d: %w", a.ID, err)
	}
	return writeSSE(w, flusher, fmt.Sprintf("id: %d\ndata: %s\n\n", a.ID, b))
}

// streamActivity is the live SSE tail: it sends the history after ?since=<seq> again,
// then sends each new activity of the task. The seq cursor joins the history and
// the live events with no gap. On a reconnect, the client sends its last seq to get
// the events that it lost. The optional ?intent=<id> limits the stream to one worker session.
func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	intentPtr := parseIntentParam(r.URL.Query().Get("intent"))
	since := activityStreamCursor(r)
	setSSEHeaders(w)

	// Subscribe BEFORE the history replay, so the stream loses no events in between.
	// The live loop skips the channel events with an id that the replay already sent.
	sub := s.engine.Broadcaster().Subscribe(t.ID)
	defer sub.Close()

	since, ok = replayActivityBacklog(w, flusher, t, intentPtr, since)
	if !ok {
		return
	}
	flusher.Flush()
	tailActivity(r.Context(), w, flusher, sub.Events, intentPtr, since)
}

// activityStreamCursor gives the start cursor of an activity stream. The automatic
// reconnect of the browser sends Last-Event-ID (the last id that it got). Use it before
// the query, so an automatic reconnect resumes exactly where it stopped. A new or manual
// connect has no header and sends since=<snapshot_cursor> from the history page.
func activityStreamCursor(r *http.Request) int64 {
	assert.That(r != nil, "request must not be nil")
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}
	return since
}

// replayActivityBacklog sends the DB backlog after since in batches until it catches up.
// This is the gap between the history snapshot and the live tail, NOT the first history
// page (the /activity/history endpoint gives that). A long task can have much more than
// one batch, so the replay reads in a loop. On a query error, it logs the error and gives
// ok=false. The handler then closes the stream, and the client reconnects and tries again
// from its last id. The broadcast can lose events, so the DB has the true data. The
// Broadcaster keeps live events in its buffer meanwhile. The live loop drops each event
// that this replay already sent (id<=since).
func replayActivityBacklog(w http.ResponseWriter, flusher http.Flusher, t *Task, intentPtr *int64, since int64) (cursorOut int64, ok bool) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	const replayBatch = 500
	start := since
	full := true
	for full {
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%s: %s", strconv.Quote(t.ID), strconv.FormatInt(since, 10), strconv.Quote(err.Error()))
			return since, false
		}
		for _, a := range items {
			if sendErr := sendActivity(w, flusher, a); sendErr != nil {
				log.Printf("[activity/stream] write: %v", sendErr)
				return since, false
			}
		}
		if cursor > since {
			since = cursor
		}
		full = len(items) >= replayBatch
	}
	assert.That(since >= start, "the replay cursor must not move back")
	return since, true
}

// tailActivity sends each new activity after since until the client goes away or the
// channel closes. When intentPtr is not nil, it sends only the steps of that intent.
func tailActivity(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ch <-chan db.Activity, intentPtr *int64, since int64) {
	assert.That(ctx != nil && w != nil && flusher != nil, "context, writer, and flusher must not be nil")
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for ctx.Err() == nil {
		var err error
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // session of one intent: only the steps of this intent
			}
			since = a.ID
			err = sendActivity(w, flusher, a)
		case <-ping.C:
			err = writeSSE(w, flusher, ": ping\n\n")
		}
		if err != nil {
			log.Printf("[activity/stream] write: %v", err)
			return
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq := parseInt64Default(r.PathValue("seq"), 0)
	assert.That(t.Store != nil, "task store must not be nil")
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy behavior for a local task (with the thinking
// rows). Inherited details are only for terminal worker intents.
// So a guessed global activity id cannot show the planner/main transcripts of a source
// or transcripts that still run.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	return t.Store.ActivityDetailWithSources(seq)
}
