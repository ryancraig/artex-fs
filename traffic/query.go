package traffic

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/replay"
)

// ExchangeMeta is one metadata row from the traffic SQLite index.
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
}

// Search returns one page of exchange metadata ordered newest first.
func (t *Traffic) Search(host string, page, size int) (out []ExchangeMeta, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.QueryContext(context.Background(), q, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err = scanExchangeMetaRows(rows)
	assert.That(len(out) <= size, "search page must not exceed page size")
	return out, err
}

func scanExchangeMetaRows(rows *sql.Rows) ([]ExchangeMeta, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	assert.That(rows != nil, "rows cursor stayed non-nil")
	return out, nil
}

func (t *Traffic) ftsFilter(term string) (cond string, arg any, ok bool) {
	assert.That(t != nil, "traffic store must not be nil")
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	quoted := ftsQuote(term)
	assert.That(quoted != "", "quoted FTS term must not be empty")
	return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, quoted, true
}

func ftsQuote(s string) string {
	out := `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	assert.That(strings.HasPrefix(out, `"`) && strings.HasSuffix(out, `"`), "FTS quote must wrap in double quotes")
	assert.That(len(out) >= 2, "quoted FTS literal must have at least 2 bytes")
	return out
}

// PageQuery holds optional filter criteria and sort order for Page.
type PageQuery struct {
	Host    string
	Hosts   []string
	Method  string
	Query   string
	Body    string
	Path    string
	Status  string
	RespMin int64
	RespMax int64
	Sort    string
	Order   string
}

func hostScopeClause(hosts []string) (clause string, args []any) {
	conditions := make([]string, 0, len(hosts))
	args = make([]any, 0, len(hosts)*2)
	seen := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		if strings.HasPrefix(host, "*.") {
			base := strings.TrimPrefix(host, "*.")
			if base == "" {
				continue
			}
			conditions = append(conditions, "(host=? OR host LIKE ? OR host LIKE ?)")
			args = append(args, base, base+":%", "%."+base)
			continue
		}
		conditions = append(conditions, "(host=? OR host LIKE ?)")
		args = append(args, host, host+":%")
	}
	if len(conditions) == 0 {
		return "", nil
	}
	clause = "(" + strings.Join(conditions, " OR ") + ")"
	assert.That(len(args) >= len(conditions)*2, "each host scope condition needs at least 2 args")
	assert.That(clause != "", "non-empty conditions must produce clause")
	return clause, args
}

func sortColumn(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "status":
		return "status"
	case "resp_len":
		return "resp_len"
	default:
		return "ts"
	}
}

func statusFilter(s string) (cond string, args []any, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1] == 'x' && s[2] == 'x' {
		base := int(s[0]-'0') * 100
		assert.That(base >= 100 && base <= 500, "status class base must be 100..500")
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		assert.That(err == nil, "parsed status integer succeeded")
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

type whereBuilder struct {
	sql  strings.Builder
	args []any
}

func (wb *whereBuilder) add(cond string, vs ...any) {
	assert.That(wb != nil && cond != "", "builder and condition required")
	if wb.sql.Len() == 0 {
		wb.sql.WriteString(" WHERE ")
	} else {
		wb.sql.WriteString(" AND ")
	}
	wb.sql.WriteString(cond)
	wb.args = append(wb.args, vs...)
	assert.That(wb.sql.Len() > 0, "WHERE builder must grow")
}

func (t *Traffic) buildPageWhere(f PageQuery) (where string, args []any) {
	assert.That(t != nil, "traffic store must not be nil")
	var wb whereBuilder
	if h := strings.TrimSpace(f.Host); h != "" {
		wb.add("host LIKE ?", "%"+h+"%")
	}
	if cond, scopeArgs := hostScopeClause(f.Hosts); cond != "" {
		wb.add(cond, scopeArgs...)
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		wb.add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		wb.add("url_template LIKE ?", "%"+p+"%")
	}
	if cond, sargs, ok := statusFilter(f.Status); ok {
		wb.add(cond, sargs...)
	}
	if f.RespMin >= 0 {
		wb.add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		wb.add("resp_len<=?", f.RespMax)
	}
	t.addPageTextFilters(&wb, f)
	assert.That(wb.sql.Len() == 0 || strings.HasPrefix(wb.sql.String(), " WHERE "), "where clause must start with WHERE")
	return wb.sql.String(), wb.args
}

func (t *Traffic) addPageTextFilters(wb *whereBuilder, f PageQuery) {
	assert.That(t != nil && wb != nil, "traffic store and builder required")
	if s := strings.TrimSpace(f.Query); s != "" {
		like := "%" + s + "%"
		const meta = "id LIKE ? OR host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?"
		if cond, arg, ok := t.ftsFilter(s); ok {
			wb.add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, like, arg)
		} else {
			wb.add("("+meta+")", like, like, like, like, like, like, like)
		}
	}
	if b := strings.TrimSpace(f.Body); b != "" {
		if cond, arg, ok := t.ftsFilter(b); ok {
			wb.add(cond, arg)
		}
	}
	assert.That(wb != nil, "builder stayed non-nil")
}

// Page returns one filtered, sorted page of exchange metadata plus total count.
func (t *Traffic) Page(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	where, args := t.buildPageWhere(f)
	ctx := context.Background()
	var countQ strings.Builder
	countQ.WriteString("SELECT COUNT(*) FROM exchanges")
	countQ.WriteString(where)
	if countErr := t.db.QueryRowContext(ctx, countQ.String(), args...).Scan(&total); countErr != nil {
		return nil, 0, countErr
	}
	col := sortColumn(f.Sort)
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	var sel strings.Builder
	sel.WriteString("SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges")
	sel.WriteString(where)
	sel.WriteString(" ORDER BY ")
	sel.WriteString(col)
	sel.WriteByte(' ')
	sel.WriteString(dir)
	sel.WriteString(", id DESC LIMIT ? OFFSET ?")
	qargs := make([]any, 0, len(args)+2)
	qargs = append(qargs, args...)
	qargs = append(qargs, size, page*size)
	rs, err := t.db.QueryContext(ctx, sel.String(), qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if closeErr := rs.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	rows, err = scanExchangeMetaRows(rs)
	assert.That(len(rows) <= size, "page result must not exceed requested size")
	return rows, total, err
}

// Get returns the raw request and response text for one exchange ID.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	req, resp, err = t.getCtx(context.Background(), id)
	assert.That(err != nil || req != "" || resp != "" || id != "", "exchange fetch completed")
	return req, resp, err
}

func (t *Traffic) getCtx(ctx context.Context, id string) (req, resp string, err error) {
	assert.That(t != nil && t.db != nil && ctx != nil, "traffic store, db, and context required")
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRowContext(ctx, `SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	return t.getLegacyExchangeText(ctx, id)
}

func (t *Traffic) getLegacyExchangeText(ctx context.Context, id string) (req, resp string, err error) {
	assert.That(t != nil && ctx != nil, "traffic store and context required")
	var rel string
	if scanErr := t.db.QueryRowContext(ctx, `SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); scanErr != nil {
		return "", "", scanErr
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s has no body record", id)
	}
	rb, readErr := readFileSafe(filepath.Join(t.dir, rel, "request.http"))
	if readErr != nil && !os.IsNotExist(readErr) {
		return "", "", readErr
	}
	pb, readErr := readFileSafe(filepath.Join(t.dir, rel, "response.http"))
	if readErr != nil && !os.IsNotExist(readErr) {
		return "", "", readErr
	}
	assert.That(rel != "", "legacy exchange path must not be empty")
	return string(rb), string(pb), nil
}

func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	b.WriteByte('\n')
	b.Write(body)
	if blob.Valid && blob.String != "" {
		_, err := fmt.Fprintf(&b, "\n…[truncated] @blob sha256:%s (len=%d)", blob.String, total)
		assert.That(err == nil, "strings.Builder Fprintf cannot fail")
	}
	out := b.String()
	assert.That(len(out) > len(head), "assembled HTTP message must include header and separator")
	return out
}

// HostCount holds one recorded host name and its exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

func scanHostCountRows(rows *sql.Rows) ([]HostCount, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	var out []HostCount
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	assert.That(rows != nil, "rows cursor stayed non-nil")
	return out, nil
}

// Hosts returns recorded hosts with exchange counts, most recent first.
func (t *Traffic) Hosts() (out []HostCount, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	rows, err := t.db.QueryContext(context.Background(), `SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err = scanHostCountRows(rows)
	assert.That(err != nil || len(out) == 0 || out[0].Count > 0, "grouped host count must be positive")
	return out, err
}

// HostsForScope returns recorded hosts that fall inside the task host scope.
func (t *Traffic) HostsForScope(scope []string) (out []HostCount, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	cond, args := hostScopeClause(scope)
	if cond == "" {
		return []HostCount{}, nil
	}
	var qb strings.Builder
	qb.WriteString("SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges WHERE ")
	qb.WriteString(cond)
	qb.WriteString(" GROUP BY host ORDER BY last DESC")
	rows, err := t.db.QueryContext(context.Background(), qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err = scanHostCountRows(rows)
	assert.That(cond != "", "scoped host query requires non-empty condition")
	return out, err
}

// Count returns total recorded exchanges.
func (t *Traffic) Count() (int, error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	var n int
	err := t.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM exchanges`).Scan(&n)
	assert.That(err != nil || n >= 0, "exchange count must be non-negative")
	return n, err
}

func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	out, err := t.queryCtx(context.Background(), host, contains, bodyContains, page, limit)
	assert.That(err != nil || len(out) <= 10, "agent search query must cap at 10 rows")
	return out, err
}

func (t *Traffic) queryCtx(ctx context.Context, host, contains, bodyContains string, page, limit int) (out []ExchangeMeta, err error) {
	assert.That(t != nil && t.db != nil && ctx != nil, "traffic store, db, and context required")
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	q, args, err := t.buildAgentSearchSQL(host, contains, bodyContains, page, limit)
	if err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err = scanExchangeMetaRows(rows)
	assert.That(len(out) <= limit, "agent search result must not exceed limit")
	return out, err
}

func (t *Traffic) buildAgentSearchSQL(host, contains, bodyContains string, page, limit int) (query string, args []any, err error) {
	assert.That(t != nil && limit > 0, "traffic store and positive limit required")
	query = `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE 1=1`
	if host != "" {
		hostName, port, normErr := normalizeSearchHost(host)
		if normErr != nil {
			return "", nil, normErr
		}
		query += ` AND host=?`
		args = append(args, hostName)
		if port != "" {
			authority := net.JoinHostPort(hostName, port)
			query += ` AND (url LIKE ? OR url LIKE ? OR url LIKE ?)`
			args = append(args, "%://"+authority+"/%", "%://"+authority+"?%", "%://"+authority)
		}
	}
	if contains != "" {
		query += ` AND (url LIKE ? OR url_template LIKE ?)`
		args = append(args, "%"+contains+"%", "%"+contains+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return "", nil, fmt.Errorf("full-text index is not enabled on this instance; cannot search by body")
			}
			return "", nil, fmt.Errorf("body search keyword needs at least %d characters (currently %d)", minTrigram, utf8.RuneCountInString(b))
		}
		query += ` AND ` + cond
		args = append(args, arg)
	}
	query += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	assert.That(len(args) >= 2, "agent search query must bind limit and offset")
	return query, args, nil
}

func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host is a required parameter")
	}
	switch {
	case strings.Contains(raw, "://"):
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("cannot parse host: %q", raw)
		}
		host, port = u.Hostname(), u.Port()
	case strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]"):
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	default:
		if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
			host, port = h, p
		} else {
			host = raw
		}
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", "", fmt.Errorf("cannot parse host: %q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid port: %q", port)
		}
		port = strconv.Itoa(p)
	}
	outHost := strings.ToLower(host)
	assert.That(outHost != "", "normalized host must not be empty")
	assert.That(port == "" || len(port) <= 5, "normalized port must be 1..5 digits")
	return outHost, port, nil
}

func allowReadOnlyTool(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}

func isReadOnlyTool(json.RawMessage) bool {
	return true
}

// Tools exposes read-only traffic lookup and comparison tools to agent workers.
func (t *Traffic) Tools() []actool.CoreTool {
	assert.That(t != nil, "traffic store must not be nil")
	tools := []actool.CoreTool{
		t.buildSearchTool(),
		t.buildGetTool(),
		t.buildBlobTool(),
		t.buildDiffIdentityTool(),
	}
	assert.That(len(tools) == 4, "traffic package must expose 4 tools")
	return tools
}

func (t *Traffic) buildSearchTool() actool.CoreTool {
	assert.That(t != nil, "traffic store must not be nil")
	built := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "Filter by host (required; e.g. '107.172.96.177', '107.172.96.177:8082' or 'http://107.172.96.177:8082/path')"},
				"contains":      map[string]any{"type": "string", "description": "URL substring filter (optional, e.g. 'api' / 'login')"},
				"body_contains": map[string]any{"type": "string", "description": "Full-text body search (optional, at least 3 characters), matching request/response headers and bodies, e.g. 'password' / 'root:x:0' / 'internal test'"},
				"limit":         map[string]any{"type": "integer", "description": "Entries per page, default 3, max 10"},
				"page":          map[string]any{"type": "integer", "description": "Page number, starting at 0, default 0 (paginated by ts descending)"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    isReadOnlyTool,
		Permissions: allowReadOnlyTool,
		Run:         t.runSearchTool,
	})
	assert.That(built.Name() == "traffic_search", "search tool name mismatch")
	return built
}

func (t *Traffic) runSearchTool(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	assert.That(t != nil && ctx != nil, "traffic store and context must not be nil")
	var a struct {
		Host, Contains string
		BodyContains   string `json:"body_contains"`
		Limit          int
		Page           int
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
	}
	if strings.TrimSpace(a.Host) == "" {
		return actool.Errorf("host is a required parameter: specify a bare host, host:port, or a full URL to avoid scanning the whole store."), nil
	}
	rows, err := t.queryCtx(ctx, a.Host, a.Contains, a.BodyContains, a.Page, a.Limit)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if len(rows) == 0 {
		return actool.Text("No matching traffic."), nil
	}
	type liteRow struct {
		ID      string `json:"id"`
		Method  string `json:"method"`
		URL     string `json:"url"`
		Status  int    `json:"status"`
		RespLen int    `json:"resp_len"`
	}
	lite := make([]liteRow, 0, len(rows))
	for _, r := range rows {
		lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
	}
	b, err := json.Marshal(lite)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("encode results: %v", err)), nil
	}
	assert.That(len(b) > 0, "encoded search result must not be empty")
	return actool.Text(string(b)), nil
}

func (t *Traffic) buildGetTool() actool.CoreTool {
	assert.That(t != nil, "traffic store must not be nil")
	built := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "Fetch the raw request/response of one captured exchange by id (truncated when too large). The id is the same as the traffic ID shown on the traffic page and the id returned by traffic_search; keep it complete, it is not a list row number. When the ID is already known, read it directly without searching again or re-requesting the target.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "The complete traffic ID from the traffic page or returned by traffic_search (not a list row number)"}},
			"required":   []any{"id"},
		},
		ReadOnly:    isReadOnlyTool,
		Permissions: allowReadOnlyTool,
		Run:         t.runGetTool,
	})
	assert.That(built.Name() == "traffic_get", "get tool name mismatch")
	return built
}

func (t *Traffic) runGetTool(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	assert.That(t != nil && ctx != nil, "traffic store and context must not be nil")
	var a struct{ ID string }
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
	}
	req, resp, err := t.getCtx(ctx, a.ID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	text := "=== REQUEST ===\n" + clip(req, 2500) + "\n\n=== RESPONSE ===\n" + clip(resp, 4000)
	assert.That(text != "", "formatted exchange text must not be empty")
	return actool.Text(text), nil
}

func (t *Traffic) buildBlobTool() actool.CoreTool {
	assert.That(t != nil, "traffic store must not be nil")
	built := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "Read the raw content of an oversized request/response body in segments. The part shown in traffic_get as '…[truncated] @blob sha256:<hash>' is stored here; pass that hash in to fetch the full content. Returns at most 8KB per call; use offset to keep reading (the result reports the total length). Suited to browsing backup files, source-code leaks, large JSON exports and other responses above the inline threshold.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "The 64-character hex value after @blob sha256: in traffic_get"},
				"offset": map[string]any{"type": "integer", "description": "Starting byte offset, default 0"},
				"length": map[string]any{"type": "integer", "description": "Number of bytes to read in this call, default and maximum 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    isReadOnlyTool,
		Permissions: allowReadOnlyTool,
		Run:         t.runBlobTool,
	})
	assert.That(built.Name() == "traffic_blob", "blob tool name mismatch")
	return built
}

func (t *Traffic) runBlobTool(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	assert.That(t != nil, "traffic store must not be nil")
	var a struct {
		Hash   string
		Offset int64
		Length int64
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
	}
	if a.Length <= 0 || a.Length > maxBlobRead {
		a.Length = maxBlobRead
	}
	data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if len(data) == 0 {
		return actool.Text(fmt.Sprintf("Offset %d is beyond the content length (total %d bytes).", a.Offset, total)), nil
	}
	head := fmt.Sprintf("[offset=%d read=%d total=%d]\n", a.Offset, len(data), total)
	if isBinaryBody("", data) {
		return actool.Text(head + "Binary content; first 512 bytes shown as hex:\n" + hex.EncodeToString(clipBytes(data, 512))), nil
	}
	assert.That(len(data) <= maxBlobRead, "blob tool slice must respect maxBlobRead")
	return actool.Text(head + truncateUTF8(data, len(data))), nil
}

func (t *Traffic) buildDiffIdentityTool() actool.CoreTool {
	assert.That(t != nil, "traffic store must not be nil")
	built := actool.Build(actool.Spec{
		Name: "diff_identity",
		Description: "Compare two ALREADY-RECORDED exchanges for the same endpoint captured under different identities " +
			"(baseline vs comparison) and classify the authorization outcome deterministically: shared, candidate_bola, " +
			"enforced, session_expired, not_comparable or inconclusive. Read-only: it never sends a new request, so it " +
			"cannot mutate target state. Use traffic_search to find both IDs. Request credentials, cookies and response " +
			"headers are never included in the result.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"baseline_id":   map[string]any{"type": "string", "description": "traffic ID recorded under the baseline (original) identity"},
				"comparison_id": map[string]any{"type": "string", "description": "traffic ID recorded under the other identity"},
				"note":          map[string]any{"type": "string", "description": "optional analyst note describing the two identities or the suspected object"},
			},
			"required": []any{"baseline_id", "comparison_id"},
		},
		ReadOnly:    isReadOnlyTool,
		Permissions: allowReadOnlyTool,
		Run:         t.runDiffIdentityTool,
	})
	assert.That(built.Name() == "diff_identity", "diff tool name mismatch")
	return built
}

func (t *Traffic) runDiffIdentityTool(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	assert.That(t != nil && ctx != nil, "traffic store and context must not be nil")
	var a struct {
		BaselineID   string `json:"baseline_id"`
		ComparisonID string `json:"comparison_id"`
		Note         string `json:"note"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
	}
	a.BaselineID = strings.TrimSpace(a.BaselineID)
	a.ComparisonID = strings.TrimSpace(a.ComparisonID)
	if a.BaselineID == "" || a.ComparisonID == "" {
		return actool.Errorf("baseline_id and comparison_id are required"), nil
	}
	if a.BaselineID == a.ComparisonID {
		return actool.Errorf("baseline_id and comparison_id must be different exchanges"), nil
	}
	baseline, err := t.parseRecordedExchange(ctx, a.BaselineID, "baseline")
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	comparison, err := t.parseRecordedExchange(ctx, a.ComparisonID, "comparison")
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	result := replay.Compare(baseline, comparison)
	if note := strings.TrimSpace(a.Note); note != "" {
		result.Notes = append(result.Notes, "analyst note: "+note)
	}
	b, err := json.Marshal(result)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("encode result: %v", err)), nil
	}
	assert.That(len(b) > 0, "encoded diff result must not be empty")
	return actool.Text(string(b)), nil
}

func (t *Traffic) parseRecordedExchange(ctx context.Context, id, label string) (replay.Exchange, error) {
	assert.That(t != nil && ctx != nil && id != "", "traffic store, context, and exchange ID required")
	req, resp, err := t.getCtx(ctx, id)
	if err != nil {
		return replay.Exchange{}, fmt.Errorf("read %s exchange: %w", label, err)
	}
	parsed, err := replay.ParseRaw(id, req, resp)
	if err != nil {
		return replay.Exchange{}, fmt.Errorf("parse %s exchange: %w", label, err)
	}
	assert.That(parsed.TrafficID == id, "parsed exchange ID mismatch")
	return parsed, nil
}

// SeedToolMetas returns traffic tool metadata built on a zero receiver.
func SeedToolMetas() []actool.CoreTool {
	tools := (&Traffic{}).Tools()
	assert.That(len(tools) == 4, "seed traffic tool metadata count must be 4")
	return tools
}

func clip(s string, maxLen int) string {
	assert.That(maxLen >= 0, "clip max length must be non-negative")
	if len(s) <= maxLen {
		return s
	}
	out := s[:maxLen] + fmt.Sprintf("\n... [truncated, %d bytes total; full content is in the traffic file tree] ...", len(s))
	assert.That(len(out) > maxLen, "clipped string must include truncation footer")
	return out
}
