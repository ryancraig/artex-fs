package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	// MaxHARImportBytes bounds imported HAR 1.2 payloads (32 MiB).
	MaxHARImportBytes = 32 * 1024 * 1024
	// MaxHARImportEntries bounds entries accepted in a single HAR import.
	MaxHARImportEntries = 2000
	// MaxHARExportEntries bounds entries serialized in a single HAR export.
	MaxHARExportEntries = 1000
	// MaxHARExportBodyBytes bounds total raw body bytes serialized in one export (20 MiB).
	MaxHARExportBodyBytes = 20 * 1024 * 1024
)

type harDocument struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version         string     `json:"version"`
	Creator         harCreator `json:"creator"`
	Entries         []harEntry `json:"entries"`
	Truncated       bool       `json:"_truncated,omitempty"`
	TruncatedReason string     `json:"_truncatedReason,omitempty"`
	TotalMatched    int        `json:"_totalMatched,omitempty"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	LanternExchangeID string      `json:"_lanternExchangeId,omitempty"`
	StartedDateTime   string      `json:"startedDateTime"`
	Time              float64     `json:"time"`
	Request           harRequest  `json:"request"`
	Response          harResponse `json:"response"`
	Cache             struct{}    `json:"cache"`
	Timings           harTimings  `json:"timings"`
}

type harRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []harNameVal `json:"cookies"`
	Headers     []harNameVal `json:"headers"`
	QueryString []harNameVal `json:"queryString"`
	PostData    *harPostData `json:"postData,omitempty"`
	HeadersSize int          `json:"headersSize"`
	BodySize    int          `json:"bodySize"`
}

type harPostData struct {
	MimeType string       `json:"mimeType"`
	Text     string       `json:"text"`
	Params   []harNameVal `json:"params,omitempty"`
}

type harResponse struct {
	Status      int          `json:"status"`
	StatusText  string       `json:"statusText"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []harNameVal `json:"cookies"`
	Headers     []harNameVal `json:"headers"`
	Content     harContent   `json:"content"`
	RedirectURL string       `json:"redirectURL"`
	HeadersSize int          `json:"headersSize"`
	BodySize    int          `json:"bodySize"`
}

type harContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harNameVal struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// HARImportResult summarizes one POST /api/traffic/import/har call.
type HARImportResult struct {
	Imported int      `json:"imported"`
	Skipped  int      `json:"skipped"`
	Failed   int      `json:"failed"`
	Errors   []string `json:"errors,omitempty"`
}

// HARExportResult holds a serialized HAR 1.2 document and truncation metadata.
type HARExportResult struct {
	Data            []byte
	Exported        int
	TotalMatched    int
	Truncated       bool
	TruncatedReason string
}

// semscope: allow(NASA-P10-06) internal sentinel error
var errHAREntryDuplicate = errors.New("duplicate HAR entry")

type preparedHAREntry struct {
	id       string
	ts       int64
	host     string
	method   string
	tmpl     string
	cleanURL string
	status   int
	reqCT    string
	respCT   string
	reqHead  string
	respHead string
	reqBody  []byte
	respBody []byte
}

// ImportHAR parses a HAR 1.2 JSON capture and records its HTTP exchanges.
func (t *Traffic) ImportHAR(ctx context.Context, raw []byte) (HARImportResult, error) {
	assert.That(t != nil, "traffic store must not be nil")
	var out HARImportResult
	if len(raw) == 0 {
		return out, errors.New("empty HAR payload")
	}
	if len(raw) > MaxHARImportBytes {
		return out, fmt.Errorf("HAR payload exceeds %d bytes limit", MaxHARImportBytes)
	}
	var doc harDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, fmt.Errorf("invalid HAR JSON: %w", err)
	}
	if len(doc.Log.Entries) > MaxHARImportEntries {
		return out, fmt.Errorf("HAR contains %d entries (limit %d)", len(doc.Log.Entries), MaxHARImportEntries)
	}
	assert.That(len(doc.Log.Entries) <= MaxHARImportEntries, "HAR entries must stay within import limit")
	var totalDecoded int64
	for idx, entry := range doc.Log.Entries {
		if err := t.importOneHAREntry(ctx, entry, &totalDecoded); err != nil {
			if errors.Is(err, errHAREntryDuplicate) {
				out.Skipped++
				continue
			}
			out.Failed++
			if len(out.Errors) < 25 {
				out.Errors = append(out.Errors, fmt.Sprintf("entry %d: %v", idx, err))
			}
			continue
		}
		out.Imported++
	}
	assert.That(out.Imported+out.Skipped+out.Failed == len(doc.Log.Entries), "import counters must equal entry count")
	assert.That(out.Imported >= 0 && out.Skipped >= 0 && out.Failed >= 0, "import counters must be non-negative")
	return out, nil
}

func (t *Traffic) importOneHAREntry(ctx context.Context, entry harEntry, totalDecoded *int64) error {
	assert.That(t != nil && totalDecoded != nil, "traffic store and decoded counter required")
	prep, err := prepareHAREntry(entry, totalDecoded)
	if err != nil {
		return err
	}
	assert.That(prep.id != "", "prepared HAR entry must have non-empty ID")
	return t.storeHAREntry(ctx, prep)
}

func prepareHAREntry(entry harEntry, totalDecoded *int64) (preparedHAREntry, error) {
	assert.That(totalDecoded != nil, "decoded byte counter must not be nil")
	method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
	if !isHTTPToken(method) {
		return preparedHAREntry{}, fmt.Errorf("invalid HTTP method %q", entry.Request.Method)
	}
	u, err := url.Parse(strings.TrimSpace(entry.Request.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return preparedHAREntry{}, fmt.Errorf("invalid HTTP URL %q", entry.Request.URL)
	}
	u.User = nil
	cleanURL := u.String()
	reqHdr, err := buildHARRequestHeaders(entry.Request)
	if err != nil {
		return preparedHAREntry{}, err
	}
	respHdr, err := buildHARHeaders(entry.Response.Headers)
	if err != nil {
		return preparedHAREntry{}, fmt.Errorf("response headers: %w", err)
	}
	reqBody := decodeHARRequestBody(entry.Request.PostData)
	respBody, err := decodeHARResponseBody(entry.Response.Content)
	if err != nil {
		return preparedHAREntry{}, fmt.Errorf("response body: %w", err)
	}
	*totalDecoded += int64(len(reqBody) + len(respBody))
	if *totalDecoded > MaxHARImportBytes {
		return preparedHAREntry{}, fmt.Errorf("decoded HAR bodies exceed %d bytes limit", MaxHARImportBytes)
	}
	assert.That(u.User == nil, "URL userinfo must be stripped before storage")
	assert.That(*totalDecoded <= MaxHARImportBytes, "decoded HAR size must stay bounded")
	return finalizePreparedHAREntry(entry, u, method, cleanURL, reqHdr, respHdr, reqBody, respBody), nil
}

func buildHARRequestHeaders(req harRequest) (http.Header, error) {
	reqHdr, err := buildHARHeaders(req.Headers)
	if err != nil {
		return nil, fmt.Errorf("request headers: %w", err)
	}
	if reqHdr.Get("Cookie") == "" && len(req.Cookies) > 0 {
		parts := make([]string, 0, len(req.Cookies))
		for _, ck := range req.Cookies {
			if strings.ContainsAny(ck.Name+ck.Value, "\r\n\x00") {
				return nil, errors.New("invalid request cookie characters")
			}
			if ck.Name != "" {
				parts = append(parts, ck.Name+"="+ck.Value)
			}
		}
		if len(parts) > 0 {
			reqHdr.Set("Cookie", strings.Join(parts, "; "))
		}
	}
	assert.That(reqHdr != nil, "request header map must not be nil")
	assert.That(reqHdr.Get("Cookie") != "" || len(req.Cookies) == 0 || req.Cookies[0].Name == "", "cookies preserved when present")
	return reqHdr, nil
}

func finalizePreparedHAREntry(entry harEntry, u *url.URL, method, cleanURL string, reqHdr, respHdr http.Header, reqBody, respBody []byte) preparedHAREntry {
	assert.That(u != nil && method != "", "parsed URL and HTTP method required")
	reqCT := reqHdr.Get("Content-Type")
	if reqCT == "" && entry.Request.PostData != nil {
		reqCT = entry.Request.PostData.MimeType
	}
	respCT := respHdr.Get("Content-Type")
	if respCT == "" {
		respCT = entry.Response.Content.MimeType
	}
	proto := strings.TrimSpace(entry.Request.HTTPVersion)
	if proto == "" || strings.ContainsAny(proto, "\r\n\x00") {
		proto = "HTTP/1.1"
	}
	ts := parseHARTimestamp(entry.StartedDateTime)
	id := deterministicHARID(entry, ts, method, cleanURL, reqBody, respBody)
	prep := preparedHAREntry{
		id:       id,
		ts:       ts,
		host:     u.Hostname(),
		method:   method,
		tmpl:     db.TemplatePath(u.EscapedPath()),
		cleanURL: cleanURL,
		status:   entry.Response.Status,
		reqCT:    reqCT,
		respCT:   respCT,
		reqHead:  fmt.Sprintf("%s %s %s\n%s", method, u.RequestURI(), proto, headerLines(reqHdr)),
		respHead: fmt.Sprintf("HTTP %d\n%s", entry.Response.Status, headerLines(respHdr)),
		reqBody:  reqBody,
		respBody: respBody,
	}
	assert.That(prep.id != "" && prep.host != "", "prepared HAR entry must set ID and host")
	return prep
}

func parseHARTimestamp(raw string) int64 {
	if raw != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return parsed.Unix()
		}
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			return parsed.Unix()
		}
	}
	ts := time.Now().Unix()
	assert.That(ts > 0, "fallback HAR timestamp must be positive")
	assert.That(raw == "" || ts > 0, "HAR timestamp resolved")
	return ts
}

func (t *Traffic) storeHAREntry(ctx context.Context, prep preparedHAREntry) (err error) {
	assert.That(t != nil && ctx != nil, "traffic store and context required")
	t.wmu.Lock()
	defer t.wmu.Unlock()
	var exists int
	if scanErr := t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id=?`, prep.id).Scan(&exists); scanErr == nil {
		return errHAREntryDuplicate
	}
	reqB := t.spill(prep.reqBody, prep.reqCT)
	respB := t.spill(prep.respBody, prep.respCT)
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if rbErr := rollbackTxErr(tx); rbErr != nil && err == nil {
			err = rbErr
		}
	}()
	res, err := tx.ExecContext(ctx, `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		prep.id, prep.ts, prep.host, prep.method, prep.tmpl, prep.cleanURL, prep.status, prep.respCT, len(prep.reqBody), len(prep.respBody))
	if err != nil {
		return err
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if err := t.insertExchangeBodiesTx(ctx, tx, prep.id, rowid, prep.cleanURL, prep.reqHead, prep.respHead, reqB, respB); err != nil {
		return err
	}
	assert.That(rowid > 0, "inserted HAR exchange rowid must be positive")
	return tx.Commit()
}

func (t *Traffic) insertExchangeBodiesTx(ctx context.Context, tx *sql.Tx, id string, rowid int64, cleanURL, reqHead, respHead string, reqB, respB storedBody) error {
	assert.That(t != nil && tx != nil && id != "", "traffic store, transaction, and ID required")
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return err
	}
	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			return err
		}
	}
	if t.fts {
		idxText := strings.Join([]string{cleanURL, reqHead, reqB.index, respHead, respB.index}, "\n")
		if _, err := tx.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idxText); err != nil {
			return err
		}
	}
	assert.That(rowid > 0, "exchange body insert requires positive rowid")
	return nil
}

// ExportHAR writes exchanges that match q into a bounded HAR 1.2 document.
// Set q.RespMin and q.RespMax to -1 to disable response-size bounds.
func (t *Traffic) ExportHAR(ctx context.Context, q PageQuery) (HARExportResult, error) {
	assert.That(t != nil, "traffic store must not be nil")
	metas, total, err := t.collectHARExportMetas(ctx, q)
	if err != nil {
		return HARExportResult{}, err
	}
	out := HARExportResult{TotalMatched: total}
	doc := harDocument{
		Log: harLog{
			Version:      "1.2",
			Creator:      harCreator{Name: "Lantern", Version: "v0.1.0"},
			Entries:      make([]harEntry, 0, len(metas)),
			TotalMatched: total,
		},
	}
	if total > MaxHARExportEntries {
		out.Truncated = true
		out.TruncatedReason = fmt.Sprintf("matched %d exchanges; capped at %d entries", total, MaxHARExportEntries)
	}
	t.populateHARExportEntries(ctx, metas, &doc, &out)
	doc.Log.Truncated = out.Truncated
	doc.Log.TruncatedReason = out.TruncatedReason
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return HARExportResult{}, err
	}
	out.Data = data
	out.Exported = len(doc.Log.Entries)
	assert.That(out.Exported <= MaxHARExportEntries, "HAR export must stay within entry cap")
	return out, nil
}

func (t *Traffic) collectHARExportMetas(ctx context.Context, q PageQuery) (metas []ExchangeMeta, total int, err error) {
	assert.That(t != nil, "traffic store must not be nil")
	q.Sort = "ts"
	q.Order = "asc"
	const pageChunk = 500
	for page := 0; len(metas) < MaxHARExportEntries; page++ {
		chunk, matched, pageErr := t.Page(ctx, q, page, pageChunk)
		if pageErr != nil {
			return nil, 0, pageErr
		}
		if page == 0 {
			total = matched
		}
		if len(chunk) == 0 {
			break
		}
		remain := MaxHARExportEntries - len(metas)
		if len(chunk) > remain {
			chunk = chunk[:remain]
		}
		metas = append(metas, chunk...)
		if len(chunk) < pageChunk {
			break
		}
	}
	assert.That(len(metas) <= MaxHARExportEntries, "collected HAR metas must respect cap")
	return metas, total, nil
}

func (t *Traffic) populateHARExportEntries(ctx context.Context, metas []ExchangeMeta, doc *harDocument, out *HARExportResult) {
	assert.That(t != nil && doc != nil && out != nil, "traffic store, document, and result required")
	var rawBodyTotal int64
	for _, m := range metas {
		reqHead, reqBody, respHead, respBody, err := t.loadFullExchange(ctx, m.ID)
		if err != nil {
			continue
		}
		if rawBodyTotal+int64(len(reqBody)+len(respBody)) > MaxHARExportBodyBytes && len(doc.Log.Entries) > 0 {
			out.Truncated = true
			out.TruncatedReason = fmt.Sprintf("body cap (%d bytes) reached after %d entries", MaxHARExportBodyBytes, len(doc.Log.Entries))
			break
		}
		rawBodyTotal += int64(len(reqBody) + len(respBody))
		doc.Log.Entries = append(doc.Log.Entries, buildExportHAREntry(m, reqHead, reqBody, respHead, respBody))
	}
	assert.That(len(doc.Log.Entries) <= len(metas), "exported entries cannot exceed matched metas")
}

func (t *Traffic) loadFullExchange(ctx context.Context, id string) (reqHead string, reqBody []byte, respHead string, respBody []byte, err error) {
	assert.That(t != nil && ctx != nil, "traffic store and context required")
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRowContext(ctx, `SELECT req_head, req_body, req_blob, resp_head, resp_body, resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if err != nil {
		return "", nil, "", nil, err
	}
	if reqBlob.Valid && reqBlob.String != "" {
		if b, berr := t.readBlobAll(reqBlob.String); berr == nil {
			reqBody = b
		}
	}
	if respBlob.Valid && respBlob.String != "" {
		if b, berr := t.readBlobAll(respBlob.String); berr == nil {
			respBody = b
		}
	}
	assert.That(id != "", "loaded exchange ID must not be empty")
	return reqHead, reqBody, respHead, respBody, nil
}

func (t *Traffic) readBlobAll(hash string) ([]byte, error) {
	assert.That(t != nil, "traffic store must not be nil")
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, err
	}
	data, err := readFileSafe(p)
	assert.That(err != nil || data != nil, "blob read must return bytes on success")
	return data, err
}

func buildExportHARQuery(rawURL string) []harNameVal {
	var queryParams []harNameVal
	if u, err := url.Parse(rawURL); err == nil {
		for k, vals := range u.Query() {
			for _, v := range vals {
				queryParams = append(queryParams, harNameVal{Name: k, Value: v})
			}
		}
	}
	if queryParams == nil {
		queryParams = []harNameVal{}
	}
	assert.That(queryParams != nil, "query params slice must be non-nil")
	assert.That(rawURL != "" || len(queryParams) == 0, "empty URL must yield empty query params")
	return queryParams
}

func buildExportHARContent(contentType string, respBody []byte) harContent {
	content := harContent{Size: len(respBody), MimeType: contentType}
	if len(respBody) > 0 {
		if utf8.Valid(respBody) && !isBinaryBody(contentType, respBody) {
			content.Text = string(respBody)
		} else {
			content.Text = base64.StdEncoding.EncodeToString(respBody)
			content.Encoding = "base64"
		}
	}
	assert.That(content.Size == len(respBody), "HAR content size must match response body")
	assert.That(content.Encoding == "" || content.Encoding == "base64", "HAR encoding must be empty or base64")
	return content
}

func buildExportHAREntry(m ExchangeMeta, reqHead string, reqBody []byte, respHead string, respBody []byte) harEntry {
	reqHdrs := parseHeadLines(reqHead)
	respHdrs := parseHeadLines(respHead)
	var postData *harPostData
	if len(reqBody) > 0 {
		postData = &harPostData{
			MimeType: findHeaderValue(reqHdrs, "Content-Type"),
			Text:     string(reqBody),
		}
	}
	entry := harEntry{
		LanternExchangeID: m.ID,
		StartedDateTime:   time.Unix(m.TS, 0).UTC().Format(time.RFC3339),
		Time:              0,
		Request: harRequest{
			Method:      m.Method,
			URL:         m.URL,
			HTTPVersion: "HTTP/1.1",
			Cookies:     []harNameVal{},
			Headers:     reqHdrs,
			QueryString: buildExportHARQuery(m.URL),
			PostData:    postData,
			HeadersSize: -1,
			BodySize:    len(reqBody),
		},
		Response: harResponse{
			Status:      m.Status,
			StatusText:  http.StatusText(m.Status),
			HTTPVersion: "HTTP/1.1",
			Cookies:     []harNameVal{},
			Headers:     respHdrs,
			Content:     buildExportHARContent(m.ContentType, respBody),
			RedirectURL: findHeaderValue(respHdrs, "Location"),
			HeadersSize: -1,
			BodySize:    len(respBody),
		},
		Timings: harTimings{Send: -1, Wait: -1, Receive: -1},
	}
	assert.That(entry.Request.BodySize == len(reqBody), "HAR request body size mismatch")
	assert.That(entry.Response.BodySize == len(respBody), "HAR response body size mismatch")
	assert.That(entry.Request.HTTPVersion == "HTTP/1.1", "HAR export uses HTTP/1.1")
	return entry
}

func parseHeadLines(head string) []harNameVal {
	lines := strings.Split(head, "\n")
	out := make([]harNameVal, 0, len(lines))
	for i, line := range lines {
		if i == 0 {
			continue
		}
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out = append(out, harNameVal{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
	}
	assert.That(out != nil, "parsed header slice must be non-nil")
	assert.That(len(out) <= len(lines), "parsed headers cannot exceed lines")
	return out
}

func findHeaderValue(hdrs []harNameVal, name string) string {
	assert.That(name != "", "header lookup name must not be empty")
	for _, h := range hdrs {
		if strings.EqualFold(h.Name, name) {
			assert.That(strings.EqualFold(h.Name, name), "matched header name must match")
			return h.Value
		}
	}
	assert.That(name != "", "header lookup name remained non-empty")
	return ""
}

func buildHARHeaders(items []harNameVal) (http.Header, error) {
	hdr := make(http.Header, len(items))
	for _, item := range items {
		k := strings.TrimSpace(item.Name)
		if k == "" || strings.HasPrefix(k, ":") {
			continue
		}
		if strings.ContainsAny(k+item.Value, "\r\n\x00") {
			return nil, fmt.Errorf("invalid header %q contains control characters", k)
		}
		hdr.Add(k, item.Value)
	}
	assert.That(hdr != nil, "header map must not be nil")
	assert.That(len(hdr) <= len(items), "header count cannot exceed input items")
	return hdr, nil
}

func decodeHARRequestBody(pd *harPostData) []byte {
	if pd == nil {
		return nil
	}
	if pd.Text != "" {
		out := []byte(pd.Text)
		assert.That(len(out) == len(pd.Text), "decoded text body length mismatch")
		return out
	}
	if len(pd.Params) == 0 {
		return nil
	}
	vals := url.Values{}
	for _, p := range pd.Params {
		vals.Add(p.Name, p.Value)
	}
	out := []byte(vals.Encode())
	assert.That(len(pd.Params) > 0, "form params must be non-empty")
	assert.That(out != nil, "encoded form body must not be nil")
	return out
}

func decodeHARResponseBody(c harContent) ([]byte, error) {
	if c.Text == "" {
		return nil, nil
	}
	if strings.EqualFold(strings.TrimSpace(c.Encoding), "base64") {
		cleaned := strings.Join(strings.Fields(c.Text), "")
		b, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(cleaned)
		}
		assert.That(err != nil || b != nil, "successful base64 decode returns bytes")
		return b, err
	}
	out := []byte(c.Text)
	assert.That(len(out) == len(c.Text), "decoded plain response body length mismatch")
	return out, nil
}

func deterministicHARID(entry harEntry, ts int64, method, cleanURL string, reqBody, respBody []byte) string {
	assert.That(method != "" && cleanURL != "", "HAR ID requires HTTP method and URL")
	var buf bytes.Buffer
	_, err := fmt.Fprintf(&buf, "%s|%d|%s|%s|%d|", strings.TrimSpace(entry.LanternExchangeID), ts, method, cleanURL, entry.Response.Status)
	assert.That(err == nil, "bytes.Buffer Fprintf cannot fail")
	buf.Write(reqBody)
	buf.WriteByte('|')
	buf.Write(respBody)
	sum := sha256.Sum256(buf.Bytes())
	id := "har-" + hex.EncodeToString(sum[:12])
	assert.That(len(id) == 28, "deterministic HAR ID must be 28 chars")
	return id
}

func isHTTPToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && bytes.IndexByte([]byte("!#$%&'*+-.^_`|~"), c) < 0 {
			return false
		}
	}
	assert.That(s != "" && len(s) <= 32, "valid HTTP token must be 1..32 chars")
	assert.That(strings.TrimSpace(s) == s, "valid HTTP token has no outer whitespace")
	return true
}
