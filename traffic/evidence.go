package traffic

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxLegacyHeadBytes = 1 << 20
	maxLegacyHeadLines = 65536
)

// EvidenceExchange exposes complete captured bodies while the consumer runs.
// ReadEvidence closes readers before it releases the write lock so host remove
// calls cannot unlink a blob during an evidence copy.
type EvidenceExchange struct {
	ID, URL, Method, ContentType string
	TS                           int64
	Status                       int
	ReqHead, RespHead            string
	ReqLen, RespLen              int64
	ReqHash, RespHash            string
	Request, Response            io.Reader
}

// EvidenceConsumer processes one captured EvidenceExchange under lock.
type EvidenceConsumer interface {
	Consume(EvidenceExchange) error
}

// ReadEvidence streams each requested exchange ID to consumer under the write lock.
func (t *Traffic) ReadEvidence(ctx context.Context, ids []string, consumer EvidenceConsumer) error {
	assert.That(ctx != nil && consumer != nil, "context and consumer must not be nil")
	if t == nil {
		return errors.New("traffic recording store is unavailable")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := t.readEvidence(ctx, id, consumer); err != nil {
			return fmt.Errorf("traffic %s: %w", id, err)
		}
	}
	assert.That(t.db != nil, "traffic database handle must remain non-nil")
	return nil
}

func (t *Traffic) readEvidence(ctx context.Context, id string, consumer EvidenceConsumer) (err error) {
	assert.That(t != nil && consumer != nil, "traffic store and consumer required")
	assert.That(id != "", "exchange id must not be empty")
	e := EvidenceExchange{ID: id}
	var legacy string
	if scanErr := t.db.QueryRowContext(ctx, `SELECT ts,url,method,status,content_type,req_len,resp_len,path FROM exchanges WHERE id=?`, id).
		Scan(&e.TS, &e.URL, &e.Method, &e.Status, &e.ContentType, &e.ReqLen, &e.RespLen, &legacy); scanErr != nil {
		return scanErr
	}
	var req, resp []byte
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRowContext(ctx, `SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&e.ReqHead, &req, &reqBlob, &e.RespHead, &resp, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && legacy != "" {
		return t.readLegacyEvidence(legacy, e, consumer)
	}
	if err != nil {
		return err
	}
	reqReader, reqFile, reqHash, err := t.openEvidenceBody(req, reqBlob)
	if err != nil {
		return err
	}
	if reqFile != nil {
		defer func() {
			if closeErr := reqFile.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}()
	}
	respReader, respFile, respHash, err := t.openEvidenceBody(resp, respBlob)
	if err != nil {
		return err
	}
	if respFile != nil {
		defer func() {
			if closeErr := respFile.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}()
	}
	e.Request, e.ReqHash = reqReader, reqHash
	e.Response, e.RespHash = respReader, respHash
	assert.That(e.Request != nil && e.Response != nil, "evidence readers must not be nil")
	return consumer.Consume(e)
}

func (t *Traffic) openEvidenceBody(inline []byte, blob sql.NullString) (io.Reader, *os.File, string, error) {
	assert.That(t != nil, "traffic store must not be nil")
	if !blob.Valid || blob.String == "" {
		r := bytes.NewReader(inline)
		assert.That(r != nil, "inline body reader must not be nil")
		return r, nil, "", nil
	}
	f, _, err := t.Blob(blob.String)
	if err != nil {
		return nil, nil, "", err
	}
	assert.That(f != nil, "opened blob file must not be nil")
	return f, f, blob.String, nil
}

func (t *Traffic) readLegacyEvidence(legacy string, e EvidenceExchange, consumer EvidenceConsumer) (err error) {
	assert.That(t != nil && consumer != nil, "traffic store and consumer required")
	if !filepath.IsLocal(legacy) {
		return errors.New("invalid legacy traffic path")
	}
	root, err := os.OpenRoot(filepath.Join(t.dir, legacy))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	r, err := root.Open("request.http")
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := r.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	p, err := root.Open("response.http")
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := p.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	e.ReqHead, e.Request, err = splitLegacyEvidence(r)
	if err != nil {
		return err
	}
	e.RespHead, e.Response, err = splitLegacyEvidence(p)
	if err != nil {
		return err
	}
	assert.That(e.Request != nil && e.Response != nil, "legacy evidence readers must not be nil")
	return consumer.Consume(e)
}

func splitLegacyEvidence(r io.Reader) (headOut string, body io.Reader, err error) {
	assert.That(r != nil, "legacy evidence reader must not be nil")
	b := bufio.NewReader(r)
	var head strings.Builder
	for lines := 0; lines < maxLegacyHeadLines; lines++ {
		line, readErr := b.ReadString('\n')
		if line == "\n" || line == "\r\n" {
			assert.That(head.Len() <= maxLegacyHeadBytes, "legacy head must stay bounded")
			return head.String(), b, nil
		}
		head.WriteString(line)
		if head.Len() > maxLegacyHeadBytes {
			return "", nil, errors.New("legacy traffic message head too large")
		}
		if errors.Is(readErr, io.EOF) {
			return head.String(), b, nil
		}
		if readErr != nil {
			return "", nil, readErr
		}
	}
	return "", nil, errors.New("legacy traffic message head exceeds line limit")
}
