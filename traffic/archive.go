package traffic

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// ArchiveSnapshot holds the portable traffic subset for one task archive.
// Lantern writes large content-addressed bodies beside this manifest so tar
// writers stream them without base64 overhead.
type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

// ArchiveExchange stores one captured HTTP exchange inside an ArchiveSnapshot.
type ArchiveExchange struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	ReqLen      int    `json:"req_len"`
	RespLen     int    `json:"resp_len"`
	ReqHead     string `json:"req_head"`
	ReqBody     []byte `json:"req_body,omitempty"`
	ReqBlob     string `json:"req_blob,omitempty"`
	RespHead    string `json:"resp_head"`
	RespBody    []byte `json:"resp_body,omitempty"`
	RespBlob    string `json:"resp_blob,omitempty"`
}

func readFileSafe(path string) (data []byte, err error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	f, err := root.Open(filepath.Base(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	data, err = io.ReadAll(f)
	assert.That(clean != "", "read path must not be empty")
	assert.That(err != nil || data != nil, "successful file read returns data")
	return data, err
}

// ExportHosts writes an exact-host snapshot to dir under the traffic write lock.
func (t *Traffic) ExportHosts(ctx context.Context, hosts []string, dir string) (count int64, err error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if mkErr := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); mkErr != nil {
		return 0, mkErr
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	unique := uniqueArchiveHosts(hosts)
	if len(unique) == 0 {
		return 0, nil
	}
	snapshot, blobs, err := t.collectArchiveExchanges(ctx, unique)
	if err != nil {
		return 0, err
	}
	if copyErr := t.copyArchiveBlobs(dir, blobs, &snapshot); copyErr != nil {
		return 0, copyErr
	}
	raw, marshalErr := json.Marshal(snapshot)
	if marshalErr != nil {
		return 0, marshalErr
	}
	if writeErr := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); writeErr != nil {
		return 0, writeErr
	}
	assert.That(snapshot.Version == 1, "exported archive version must be 1")
	assert.That(len(raw) > 0, "exported manifest must not be empty")
	return int64(len(snapshot.Exchanges)), nil
}

func (t *Traffic) collectArchiveExchanges(ctx context.Context, hosts []string) (snapshot ArchiveSnapshot, blobs map[string]struct{}, err error) {
	assert.That(t != nil && len(hosts) > 0, "traffic store and hosts required")
	placeholders := make([]string, len(hosts))
	args := make([]any, len(hosts))
	for i, host := range hosts {
		placeholders[i] = "?"
		args[i] = host
	}
	var qb strings.Builder
	qb.WriteString("SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path FROM exchanges WHERE host IN (")
	qb.WriteString(strings.Join(placeholders, ","))
	qb.WriteString(") ORDER BY ts,id")
	rows, err := t.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return ArchiveSnapshot{}, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	snapshot = ArchiveSnapshot{Version: 1}
	blobs = map[string]struct{}{}
	for rows.Next() {
		item, scanErr := t.scanArchiveExchange(ctx, rows)
		if scanErr != nil {
			return ArchiveSnapshot{}, nil, scanErr
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				blobs[hash] = struct{}{}
			}
		}
		snapshot.Exchanges = append(snapshot.Exchanges, item)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return ArchiveSnapshot{}, nil, rowErr
	}
	assert.That(snapshot.Version == 1, "collected archive snapshot must use version 1")
	return snapshot, blobs, nil
}

func (t *Traffic) scanArchiveExchange(ctx context.Context, rows *sql.Rows) (ArchiveExchange, error) {
	assert.That(t != nil && rows != nil, "traffic store and rows required")
	var item ArchiveExchange
	var legacyPath string
	if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
		&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath); err != nil {
		return ArchiveExchange{}, err
	}
	var reqBlob, respBlob sql.NullString
	err := t.db.QueryRowContext(ctx, `SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
FROM exchange_bodies WHERE id=?`, item.ID).Scan(&item.ReqHead, &item.ReqBody, &reqBlob, &item.RespHead, &item.RespBody, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
		if readErr := t.loadLegacyArchiveExchange(legacyPath, &item); readErr != nil {
			return ArchiveExchange{}, readErr
		}
	} else if err != nil {
		return ArchiveExchange{}, err
	}
	item.ReqBlob, item.RespBlob = reqBlob.String, respBlob.String
	assert.That(item.ID != "", "scanned exchange ID must not be empty")
	return item, nil
}

func (t *Traffic) loadLegacyArchiveExchange(legacyPath string, item *ArchiveExchange) error {
	assert.That(t != nil && item != nil, "traffic store and exchange target required")
	req, readErr := readFileSafe(filepath.Join(t.dir, legacyPath, "request.http"))
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	resp, readErr := readFileSafe(filepath.Join(t.dir, legacyPath, "response.http"))
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	item.ReqHead, item.RespHead = string(req), string(resp)
	assert.That(legacyPath != "", "legacy exchange path must not be empty")
	return nil
}

func (t *Traffic) copyArchiveBlobs(dir string, blobs map[string]struct{}, snapshot *ArchiveSnapshot) error {
	assert.That(t != nil && snapshot != nil, "traffic store and snapshot required")
	for hash := range blobs {
		source, err := t.blobPath(hash)
		if err != nil {
			return err
		}
		data, err := readFileSafe(source)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), data, 0o600); err != nil {
			return err
		}
		snapshot.Blobs = append(snapshot.Blobs, hash)
	}
	sort.Strings(snapshot.Blobs)
	assert.That(len(snapshot.Blobs) == len(blobs), "copied blob count must match blob set")
	return nil
}

// ImportArchive imports only absent exchange IDs so live rows always win.
func (t *Traffic) ImportArchive(ctx context.Context, dir string) (imported int64, err error) {
	if t == nil {
		return 0, nil
	}
	raw, err := readFileSafe(filepath.Join(dir, "traffic.json"))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var snapshot ArchiveSnapshot
	if unmarshalErr := json.Unmarshal(raw, &snapshot); unmarshalErr != nil {
		return 0, unmarshalErr
	}
	if snapshot.Version != 1 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if blobErr := t.restoreArchiveBlobs(dir, snapshot.Blobs); blobErr != nil {
		return 0, blobErr
	}
	imported, err = t.insertArchiveExchanges(ctx, snapshot.Exchanges)
	assert.That(imported >= 0, "imported exchange count must be non-negative")
	assert.That(snapshot.Version == 1, "imported archive version must be 1")
	return imported, err
}

func (t *Traffic) restoreArchiveBlobs(dir string, hashes []string) error {
	assert.That(t != nil && dir != "", "traffic store and archive dir required")
	for _, hash := range hashes {
		if !blobHashRe.MatchString(hash) {
			return fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		data, err := readFileSafe(filepath.Join(dir, "blobs", hash+".bin"))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		destination := filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin")
		if _, err := os.Stat(destination); os.IsNotExist(err) {
			if err := os.MkdirAll(filepath.Dir(destination), 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(destination, data, 0o600); err != nil {
				return err
			}
		}
	}
	assert.That(t.dir != "", "traffic directory must not be empty")
	return nil
}

func rollbackTxErr(tx *sql.Tx) error {
	assert.That(tx != nil, "transaction must not be nil")
	rbErr := tx.Rollback()
	if rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
		return rbErr
	}
	assert.That(rbErr == nil || errors.Is(rbErr, sql.ErrTxDone), "rollback succeeded or tx already done")
	return nil
}

func (t *Traffic) insertArchiveExchanges(ctx context.Context, exchanges []ArchiveExchange) (imported int64, err error) {
	assert.That(t != nil && ctx != nil, "traffic store and context required")
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if rbErr := rollbackTxErr(tx); rbErr != nil && err == nil {
			err = rbErr
		}
	}()
	for _, item := range exchanges {
		added, insertErr := t.insertOneArchiveExchange(ctx, tx, item)
		if insertErr != nil {
			return imported, insertErr
		}
		if added {
			imported++
		}
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	assert.That(imported >= 0, "imported exchange count must be non-negative")
	return imported, nil
}

func (t *Traffic) insertOneArchiveExchange(ctx context.Context, tx *sql.Tx, item ArchiveExchange) (bool, error) {
	assert.That(t != nil && tx != nil, "traffic store and transaction required")
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
		item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, item.ReqBody, nullIfEmpty(item.ReqBlob),
		item.RespHead, item.RespBody, nullIfEmpty(item.RespBlob)); err != nil {
		return false, err
	}
	for _, hash := range []string{item.ReqBlob, item.RespBlob} {
		if hash != "" {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
				return false, err
			}
		}
	}
	if t.fts {
		if err := insertArchiveFTS(ctx, tx, item); err != nil {
			return false, err
		}
	}
	assert.That(n > 0, "inserted exchange must affect a row")
	return true, nil
}

func insertArchiveFTS(ctx context.Context, tx *sql.Tx, item ArchiveExchange) error {
	assert.That(ctx != nil && tx != nil, "context and transaction required")
	var rowID int64
	if err := tx.QueryRowContext(ctx, `SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
		return err
	}
	content := strings.Join([]string{item.URL, item.ReqHead, string(item.ReqBody), item.RespHead, string(item.RespBody)}, "\n")
	if _, err := tx.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
		return err
	}
	assert.That(rowID > 0, "inserted exchange rowid must be positive")
	return nil
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	assert.That(len(out) <= len(hosts), "unique host list cannot exceed input")
	assert.That(len(out) == len(seen), "unique host slice must match seen map")
	return out
}
