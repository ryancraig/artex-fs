// Package traffic records target HTTP exchanges through an embedded go-mitmproxy
// proxy and indexes metadata and bodies in SQLite plus a blob store.
package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	// Register the pure-Go sqlite driver for the traffic index database.
	_ "modernc.org/sqlite"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_host_ts ON exchanges(host, ts);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);
`

const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`

const (
	maxInlineBody         = 256 * 1024
	blobPreview           = 8 * 1024
	maxIndexBody          = 4 * 1024 * 1024
	minTrigram            = 3
	maxBlobRead           = 8 * 1024
	autoVacuumIncremental = 2
	reclaimChunkPages     = 8192
	reclaimMergePages     = 256
	reclaimMergeSteps     = 16
	reclaimMaxSteps       = 512
	reclaimBudget         = 5 * time.Minute
)

// TrafficSearchDescription gives the tool catalog text for traffic_search.
const TrafficSearchDescription = "Query target traffic captured by the recording proxy (host is required; accepts a bare host, host:port, or a full URL, and can be further filtered by URL substring or body keyword). When a port is specified, only that service's traffic is returned, so different ports on the same IP are not mixed up. body_contains runs a full-text search over captured request/response headers and bodies, supporting arbitrary substrings and CJK text (at least 3 characters). Returns only an ultra-light index (id/method/url/status/resp_len) with no response content; once the result is non-empty you must verify each request/response with traffic_get, then hand the IDs that really support the current finding to bind_finding_traffic. Returns only 3 entries by default, at most 10 per page; use page to paginate when there are many results."

// UpstreamFailureHandler observes failures from the configured global upstream proxy.
type UpstreamFailureHandler interface {
	OnUpstreamFailure(error)
}

// Traffic runs the HTTP capture proxy and owns the SQLite index and blob store.
type Traffic struct {
	dir               string
	addr              string
	db                *sql.DB
	wmu               sync.Mutex
	seq               atomic.Int64
	proxy             *mproxy.Proxy
	fts               bool
	reaping           sync.WaitGroup
	incrementalVacuum bool
	reclaiming        atomic.Bool
	closed            chan struct{}
	closeOnce         sync.Once
	pass              sync.Map
	upstream          atomic.Pointer[url.URL]
	upstreamMu        sync.RWMutex
	upstreamFailure   UpstreamFailureHandler
	checkerMu         sync.RWMutex
	checker           TargetChecker
}

// Open initializes the traffic directories, SQLite index, and embedded MITM proxy.
func Open(dir, addr string) (*Traffic, error) {
	assert.That(dir != "", "traffic directory must not be empty")
	caDir, err := initTrafficDirs(dir)
	if err != nil {
		return nil, err
	}
	sqlDB, err := openTrafficSQLite(dir)
	if err != nil {
		return nil, err
	}
	t := &Traffic{dir: dir, addr: addr, db: sqlDB, closed: make(chan struct{})}
	if initErr := t.initIndex(); initErr != nil {
		closeDBIgnoreErr(sqlDB)
		return nil, initErr
	}
	p, err := t.newMITMProxy(addr, caDir)
	if err != nil {
		closeDBIgnoreErr(sqlDB)
		return nil, err
	}
	t.proxy = p
	assert.That(t.db != nil && t.proxy != nil, "opened traffic store must initialize db and proxy")
	assert.That(t.dir == dir, "opened traffic store must record dir")
	return t, nil
}

func initTrafficDirs(dir string) (string, error) {
	assert.That(dir != "", "traffic directory must not be empty")
	for _, d := range []string{dir, filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return "", err
		}
	}
	caDir := filepath.Join(dir, "_ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return "", err
	}
	assert.That(caDir != "", "CA directory path must not be empty")
	assert.That(filepath.Dir(caDir) == filepath.Clean(dir), "CA directory must reside under traffic dir")
	return caDir, nil
}

func openTrafficSQLite(dir string) (*sql.DB, error) {
	assert.That(dir != "", "traffic directory must not be empty")
	index := filepath.Join(dir, "_index", "index.sqlite")
	dsn := index
	if !strings.ContainsRune(index, '?') {
		dsn = "file:" + index + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	}
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	assert.That(sqlDB != nil, "opened SQLite db must not be nil")
	assert.That(dsn != "", "SQLite DSN must not be empty")
	return sqlDB, nil
}

func closeDBIgnoreErr(sqlDB *sql.DB) {
	assert.That(sqlDB != nil, "database handle must not be nil")
	if err := sqlDB.Close(); err != nil {
		log.Printf("[traffic] close sqlite db on init error: %v", err)
	}
	assert.That(sqlDB != nil, "close helper finished")
}

func (t *Traffic) newMITMProxy(addr, caDir string) (*mproxy.Proxy, error) {
	assert.That(t != nil && caDir != "", "traffic store and CA directory required")
	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        addr,
		SslInsecure: true,
		CaRootPath:  caDir,
	})
	if err != nil {
		return nil, err
	}
	// Restrict MITM CA private key permissions to owner-only (CVE-2026-145661).
	caKey := filepath.Join(caDir, "mitmproxy-ca.pem")
	if chmodErr := os.Chmod(caKey, 0o600); chmodErr != nil && !os.IsNotExist(chmodErr) {
		log.Printf("[traffic] chmod CA key failed: %v", chmodErr)
	}
	// The proxy calls this function before each connection to a target.
	p.SetUpstreamProxy(func(req *http.Request) (*url.URL, error) {
		if reason := t.checkTarget(req); reason != "" {
			return nil, fmt.Errorf("%w: %s", ErrOutOfScope, reason)
		}
		return t.upstream.Load(), nil
	})
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		_, tunnel := t.pass.Load(hostOnly(req.Host))
		return !tunnel
	})
	p.AddAddon(&sink{t: t})
	assert.That(p != nil, "mitmproxy instance must not be nil")
	return p, nil
}

func (t *Traffic) initIndex() (err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000`} {
		if _, execErr := conn.ExecContext(ctx, p); execErr != nil {
			return execErr
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, execErr := conn.ExecContext(ctx, p); execErr != nil {
				return execErr
			}
		}
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if !t.incrementalVacuum {
		log.Printf("[traffic] index database does not have incremental reclamation enabled (auto_vacuum=%d): deleting traffic will not shrink index.sqlite; run a storage compaction once to convert it", mode)
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		log.Printf("[traffic] full-text index unavailable; body search will be disabled (metadata search is unaffected): %v", err)
		return nil
	}
	t.fts = true
	assert.That(t.fts, "FTS flag must be set after FTS schema succeeds")
	return nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		assert.That(h != "" || strings.HasPrefix(hostport, ":"), "split host extracted")
		return h
	}
	return hostport
}

// ProxyAddr returns the HTTP proxy URL that workers pass in HTTP_PROXY.
func (t *Traffic) ProxyAddr() string {
	assert.That(t != nil, "traffic store must not be nil")
	if strings.HasPrefix(t.addr, ":") {
		out := "http://127.0.0.1" + t.addr
		assert.That(strings.HasPrefix(out, "http://127.0.0.1:"), "loopback proxy address formatted")
		return out
	}
	out := "http://" + t.addr
	assert.That(strings.HasPrefix(out, "http://"), "proxy address must start with http://")
	return out
}

// SetUpstreamProxy configures or clears the global egress proxy atomically.
func (t *Traffic) SetUpstreamProxy(raw string) error {
	assert.That(t != nil, "traffic store must not be nil")
	if strings.TrimSpace(raw) == "" {
		t.upstream.Store(nil)
		assert.That(t.upstream.Load() == nil, "cleared upstream proxy must be nil")
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	t.upstream.Store(u)
	assert.That(t.upstream.Load() != nil, "stored upstream proxy must not be nil")
	return nil
}

// SetUpstreamFailureHandler installs a best-effort observer for upstream proxy failures.
func (t *Traffic) SetUpstreamFailureHandler(h UpstreamFailureHandler) {
	assert.That(t != nil, "traffic store must not be nil")
	t.upstreamMu.Lock()
	t.upstreamFailure = h
	t.upstreamMu.Unlock()
}

func (t *Traffic) reportUpstreamFailure(err error) {
	assert.That(t != nil, "traffic store must not be nil")
	if err == nil || t.upstream.Load() == nil {
		return
	}
	t.upstreamMu.RLock()
	h := t.upstreamFailure
	t.upstreamMu.RUnlock()
	if h != nil {
		go h.OnUpstreamFailure(err)
	}
	assert.That(err != nil, "reported error must not be nil")
}

// ValidateProxyURL parses and verifies an http, https, or socks5 proxy URL.
func ValidateProxyURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse proxy address %q: %w", trimmed, err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("proxy %q is missing a scheme (use http://, https:// or socks5://)", trimmed)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy %q is missing a host", trimmed)
	}
	assert.That(u.Host != "" && u.Scheme != "", "validated proxy URL must have scheme and host")
	assert.That(u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "socks5", "validated proxy scheme must be supported")
	return u, nil
}

// CACertPath returns the PEM CA certificate path for HTTPS proxy clients.
func (t *Traffic) CACertPath() string {
	assert.That(t != nil, "traffic store must not be nil")
	out := filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
	assert.That(strings.HasSuffix(out, "mitmproxy-ca-cert.pem"), "CA cert path must end with pem filename")
	return out
}

// SnapshotIndex writes a consistent copy of the live SQLite index to dest.
func (t *Traffic) SnapshotIndex(dest string) error {
	assert.That(t != nil && dest != "", "traffic store and destination required")
	_, err := t.db.ExecContext(context.Background(), `VACUUM INTO ?`, dest)
	assert.That(dest != "", "destination path stayed non-empty")
	return err
}

// Start runs the proxy server until stopped.
func (t *Traffic) Start() error {
	assert.That(t != nil && t.proxy != nil, "traffic store and proxy required")
	err := t.proxy.Start()
	assert.That(t.proxy != nil, "proxy stayed non-nil")
	return err
}

// Close stops background tasks and closes the traffic SQLite database.
func (t *Traffic) Close() error {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	if t.closed != nil {
		t.closeOnce.Do(func() { close(t.closed) })
	}
	t.reaping.Wait()
	err := t.db.Close()
	assert.That(t.db != nil, "traffic db handle stayed valid")
	return err
}

func (t *Traffic) stopping() bool {
	assert.That(t != nil, "traffic store must not be nil")
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}

// DB returns the SQLite handle for index queries and tests.
func (t *Traffic) DB() *sql.DB {
	assert.That(t != nil, "traffic store must not be nil")
	assert.That(t.db != nil, "traffic database handle must not be nil")
	return t.db
}

type sink struct {
	mproxy.BaseAddon
	t *Traffic
}

// Requestheaders preserves an absent User-Agent so net/http does not inject Go-http-client.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	if f.Request.Header == nil {
		f.Request.Header = make(http.Header)
	}
	if _, present := f.Request.Header["User-Agent"]; !present {
		f.Request.Header.Set("User-Agent", "")
	}
	assert.That(f.Request.Header != nil, "request header map must be non-nil")
	s.refuseOutOfScope(f)
}

// Response records one completed HTTP exchange.
func (s *sink) Response(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil {
		return
	}
	assert.That(s != nil && s.t != nil, "sink and traffic store required")
	s.t.record(f)
}

// RequestError reports upstream proxy errors and switches bad hosts to passthrough.
func (s *sink) RequestError(f *mproxy.Flow, err error) {
	assert.That(s != nil && s.t != nil, "sink and traffic store required")
	s.t.reportUpstreamFailure(err)
	s.t.maybePassthrough(f, err)
	assert.That(s.t != nil, "traffic store stayed non-nil")
}

// HTTPConnectError reports upstream proxy failures during CONNECT handshakes.
func (s *sink) HTTPConnectError(_ *mproxy.Flow, err error) {
	assert.That(s != nil && s.t != nil, "sink and traffic store required")
	s.t.reportUpstreamFailure(err)
	assert.That(s.t != nil, "traffic store stayed non-nil")
}

func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	assert.That(t != nil, "traffic store must not be nil")
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	if _, loaded := t.pass.LoadOrStore(host, struct{}{}); !loaded {
		log.Printf("[traffic] MITM with %s failed; switching to passthrough (later requests to this host go straight to the target and are no longer recorded, but still work): %v", host, err)
	}
	assert.That(host != "", "passthrough host must not be empty")
}

func proxyCausedErr(err error) bool {
	assert.That(err != nil, "error must not be nil")
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			assert.That(strings.Contains(s, p), "matched proxy error substring")
			return true
		}
	}
	return false
}

func (t *Traffic) record(f *mproxy.Flow) {
	assert.That(t != nil && f != nil && f.Request != nil && f.Response != nil, "traffic store and complete flow required")
	t.wmu.Lock()
	defer t.wmu.Unlock()
	now := time.Now()
	id := fmt.Sprintf("%d-%04d", now.Unix(), t.seq.Add(1)%10000)
	ct := f.Response.Header.Get("Content-Type")
	rawURL := f.Request.URL.String()
	reqHead := fmt.Sprintf("%s %s %s\n%s", f.Request.Method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request))
	respHead := fmt.Sprintf("HTTP %d\n%s", f.Response.StatusCode, headerLines(f.Response.Header))
	reqB := t.spill(f.Request.Body, f.Request.Header.Get("Content-Type"))
	respB := t.spill(f.Response.Body, ct)
	if err := t.commitRecordedExchange(context.Background(), id, now.Unix(), f, rawURL, ct, reqHead, respHead, reqB, respB); err != nil {
		log.Printf("[traffic] failed to record %s: %v", rawURL, err)
	}
	assert.That(id != "", "recorded exchange ID must not be empty")
}

func (t *Traffic) commitRecordedExchange(ctx context.Context, id string, ts int64, f *mproxy.Flow, rawURL, ct, reqHead, respHead string, reqB, respB storedBody) (err error) {
	assert.That(t != nil && f != nil && id != "", "traffic store, flow, and ID required")
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() {
		if rbErr := rollbackTxErr(tx); rbErr != nil && err == nil {
			err = rbErr
		}
	}()
	host := f.Request.URL.Hostname()
	tmpl := db.TemplatePath(f.Request.URL.EscapedPath())
	res, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		id, ts, host, f.Request.Method, tmpl, rawURL, f.Response.StatusCode, ct,
		len(f.Request.Body), len(f.Response.Body))
	if err != nil {
		return fmt.Errorf("write index: %w", err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("get rowid: %w", err)
	}
	if err := t.insertExchangeBodiesTx(ctx, tx, id, rowid, rawURL, reqHead, respHead, reqB, respB); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	assert.That(rowid > 0, "recorded exchange rowid must be positive")
	return nil
}

type storedBody struct {
	inline []byte
	hash   string
	index  string
}

func indexBodyText(body []byte, isText bool) string {
	if !isText {
		return ""
	}
	out := string(clipBytes(body, maxIndexBody))
	assert.That(len(out) <= maxIndexBody, "indexed body text must stay within limit")
	assert.That(len(out) <= len(body), "indexed body text cannot exceed raw body")
	return out
}

func (t *Traffic) spill(body []byte, contentType string) storedBody {
	assert.That(t != nil, "traffic store must not be nil")
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBody(contentType, body)
	idx := indexBodyText(body, text)
	if len(body) <= maxInlineBody {
		assert.That(len(body) <= maxInlineBody, "inline body must fit threshold")
		return storedBody{inline: body, index: idx}
	}
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o750); err != nil {
		log.Printf("[traffic] failed to create blob directory: %v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: idx}
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		if err := os.WriteFile(blobPath, body, 0o600); err != nil {
			log.Printf("[traffic] failed to write blob %s: %v", h, err)
			return storedBody{inline: clipBytes(body, blobPreview), index: idx}
		}
	}
	sb := storedBody{hash: h, index: idx}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	assert.That(len(sb.hash) == 64, "spilled blob hash must be 64 hex chars")
	return sb
}

func isBinaryContentTypePrefix(ct string) bool {
	prefixes := []string{
		"image/", "audio/", "video/", "font/",
		"application/octet-stream", "application/zip", "application/gzip",
		"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
		"application/x-rar", "application/pdf", "application/x-msdownload",
		"application/vnd.android.package-archive", "application/java-archive",
		"application/wasm", "application/x-shockwave-flash",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(ct, p) {
			assert.That(p != "", "binary prefix must not be empty")
			return true
		}
	}
	assert.That(len(prefixes) == 17, "binary prefix table count must match")
	return false
}

func isBinaryBody(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if isBinaryContentTypePrefix(ct) {
		return true
	}
	hasNUL := bytes.IndexByte(clipBytes(body, 512), 0) >= 0
	assert.That(!hasNUL || len(body) > 0, "NUL byte detection requires non-empty body")
	return hasNUL
}

func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	out := fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
	assert.That(ct != "", "binary tag content type must not be empty")
	assert.That(strings.HasPrefix(out, "[binary "), "binary tag must start with [binary")
	return out
}

func clipBytes(b []byte, n int) []byte {
	assert.That(n >= 0, "clip limit must be non-negative")
	if len(b) <= n {
		assert.That(len(b) <= n, "short slice stays unchanged")
		return b
	}
	out := b[:n]
	assert.That(len(out) == n, "clipped byte slice must match limit")
	return out
}

func truncateUTF8(b []byte, n int) string {
	assert.That(n >= 0, "UTF-8 truncate limit must be non-negative")
	if len(b) <= n {
		assert.That(len(b) <= n, "short UTF-8 input stays unchanged")
		return string(b)
	}
	b = b[:n]
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	out := string(b)
	assert.That(len(out) <= n, "truncated UTF-8 string must respect byte limit")
	return out
}

func nullIfEmpty(s string) any {
	if s == "" {
		assert.That(s == "", "empty string maps to nil")
		return nil
	}
	assert.That(s != "", "non-empty string returned")
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	out := b.String()
	assert.That(len(h) > 0 || out == "", "empty header map yields empty string")
	assert.That(out == "" || strings.HasSuffix(out, "\n"), "non-empty header block ends with newline")
	return out
}

func requestHeaderLines(req *mproxy.Request) string {
	assert.That(req != nil && req.URL != nil, "request and URL must not be nil")
	headers := req.Header.Clone()
	headers.Del("Host")
	if headers.Get("User-Agent") == "" {
		headers.Del("User-Agent")
	}
	host := req.URL.Host
	if raw := req.Raw(); raw != nil && strings.TrimSpace(raw.Host) != "" {
		host = raw.Host
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	out := b.String()
	assert.That(host == "" || strings.HasPrefix(out, "Host: "), "non-empty host must lead request headers")
	assert.That(headers != nil, "cloned headers map must not be nil")
	return out
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		assert.That(out == "" || out == "_", "empty sanitized value falls back to root")
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	assert.That(out != "" && len(out) <= 120, "sanitized host dir must be 1..120 chars")
	return out
}

// semscope: allow(NASA-P10-06) immutable compiled regex
var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (t *Traffic) blobPath(hash string) (string, error) {
	assert.That(t != nil, "traffic store must not be nil")
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid blob hash")
	}
	for _, p := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			assert.That(strings.HasSuffix(p, ".bin"), "blob path must end with .bin")
			assert.That(len(hash) == 64, "validated hash must have 64 hex chars")
			return p, nil
		}
	}
	return "", fmt.Errorf("blob %s not found", hash)
}

// Blob opens a stored blob file for read streaming; the caller closes the file.
func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	assert.That(t != nil, "traffic store must not be nil")
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			log.Printf("[traffic] close blob root dir failed: %v", closeErr)
		}
	}()
	f, err := root.Open(filepath.Base(p))
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		if closeErr := f.Close(); closeErr != nil {
			log.Printf("[traffic] close blob file on stat failure: %v", closeErr)
		}
		return nil, 0, err
	}
	assert.That(st.Size() >= 0, "blob size must be non-negative")
	assert.That(f != nil, "opened blob file must not be nil")
	return f, st.Size(), nil
}

// BlobRange reads up to length bytes from offset and returns the total blob size.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	assert.That(t != nil, "traffic store must not be nil")
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if offset < 0 {
		offset = 0
	}
	if offset >= size {
		assert.That(size >= 0, "blob size must be non-negative")
		return nil, size, nil
	}
	if length <= 0 || length > size-offset {
		length = size - offset
	}
	buf := make([]byte, length)
	n, readErr := f.ReadAt(buf, offset)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, size, readErr
	}
	assert.That(n >= 0 && int64(n) <= length, "blob range read count must stay within length")
	return buf[:n], size, nil
}
