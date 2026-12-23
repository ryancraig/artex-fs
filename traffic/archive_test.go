package traffic

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testArchiveCommitChecker struct {
	fn func(id, taskID int64) (bool, error)
}

func (c testArchiveCommitChecker) IsCommitted(id, taskID int64) (bool, error) {
	return c.fn(id, taskID)
}

func mustCloseTraffic(t *testing.T, tr *Traffic) {
	t.Helper()
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Errorf("close traffic store: %v", err)
		}
	})
}

func TestTrafficArchiveRoundTripAndCurrentRowWins(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	const (
		id   = "archive-exchange-1"
		host = "archive.example"
	)
	requestHead := "POST /v1/test HTTP/1.1\nHost: archive.example"
	responseHead := "HTTP/1.1 200 OK\nContent-Type: application/json"
	if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "POST", "/v1/test", "https://archive.example/v1/test", 200,
		"application/json", 7, 11, ""); execErr != nil {
		t.Fatal(execErr)
	}
	if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, requestHead, []byte("payload"), responseHead, []byte(`{"ok":true}`)); execErr != nil {
		t.Fatal(execErr)
	}

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	count, err := tr.ExportHosts(context.Background(), []string{host, host}, archiveDir)
	if err != nil || count != 1 {
		t.Fatalf("ExportHosts count=%d err=%v", count, err)
	}
	if _, statErr := os.Stat(filepath.Join(archiveDir, "traffic.json")); statErr != nil {
		t.Fatal(statErr)
	}
	stage, err := tr.StageDeleteHostsExact(context.Background(), []string{host})
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		t.Fatalf("staged deleted=%d, want 1", stage.Deleted())
	}
	if commitErr := stage.Commit(context.Background()); commitErr != nil {
		t.Fatal(commitErr)
	}
	if _, _, getErr := tr.Get(context.Background(), id); getErr == nil {
		t.Fatal("deleted exchange remained readable")
	}
	imported, err := tr.ImportArchive(context.Background(), archiveDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v", imported, err)
	}
	req, resp, err := tr.Get(context.Background(), id)
	if err != nil || !strings.Contains(req, "payload") || !strings.Contains(resp, `{"ok":true}`) {
		t.Fatalf("restored exchange req=%q resp=%q err=%v", req, resp, err)
	}
	if _, updateErr := tr.DB().ExecContext(t.Context(), `UPDATE exchange_bodies SET resp_body=? WHERE id=?`, []byte(`{"current":true}`), id); updateErr != nil {
		t.Fatal(updateErr)
	}
	imported, err = tr.ImportArchive(context.Background(), archiveDir)
	if err != nil || imported != 0 {
		t.Fatalf("idempotent import imported=%d err=%v", imported, err)
	}
	_, resp, err = tr.Get(context.Background(), id)
	if err != nil || !strings.Contains(resp, `{"current":true}`) || strings.Contains(resp, `{"ok":true}`) {
		t.Fatalf("archive overwrote current exchange resp=%q err=%v", resp, err)
	}
}

func TestRecoverArchiveHostDeleteStageRollsBackBeforePostgresCommit(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	const host = "rollback-archive.example"
	insertArchiveRecoveryExchange(t, tr, "rollback-exchange", host)
	legacyDir := filepath.Join(trafficDir, sanitize(host))
	if mkErr := os.MkdirAll(legacyDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if writeErr := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte("request"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	stage, err := tr.StageDeleteHostsExactForArchive(context.Background(), []string{host}, 17, 42)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	checker := testArchiveCommitChecker{fn: func(id, taskID int64) (bool, error) {
		if id != 17 || taskID != 42 {
			t.Fatalf("archive id=%d task=%d, want 17/42", id, taskID)
		}
		return false, nil
	}}
	if recErr := tr.RecoverHostDeleteStages(context.Background(), checker); recErr != nil {
		t.Fatal(recErr)
	}
	if _, statErr := os.Stat(filepath.Join(legacyDir, "request.http")); statErr != nil {
		t.Fatalf("legacy traffic tree not restored: %v", statErr)
	}
	var count int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); scanErr != nil || count != 1 {
		t.Fatalf("exchange count=%d err=%v, want 1", count, scanErr)
	}
}

func TestRecoverArchiveHostDeleteStageCompletesAfterPostgresCommit(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	const host = "committed-archive.example"
	insertArchiveRecoveryExchange(t, tr, "committed-exchange", host)
	legacyDir := filepath.Join(trafficDir, sanitize(host))
	if mkErr := os.MkdirAll(legacyDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	stage, err := tr.StageDeleteHostsExactForArchive(context.Background(), []string{host}, 18, 43)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	checker := testArchiveCommitChecker{fn: func(id, taskID int64) (bool, error) {
		return id == 18 && taskID == 43, nil
	}}
	if recErr := tr.RecoverHostDeleteStages(context.Background(), checker); recErr != nil {
		t.Fatal(recErr)
	}
	if _, statErr := os.Stat(legacyDir); !os.IsNotExist(statErr) {
		t.Fatalf("committed legacy traffic tree remains: %v", statErr)
	}
	var count int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); scanErr != nil || count != 0 {
		t.Fatalf("exchange count=%d err=%v, want 0", count, scanErr)
	}
}

func insertArchiveRecoveryExchange(t *testing.T, tr *Traffic, id, host string) {
	t.Helper()
	if _, err := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
}

func simulateTrafficStageProcessExit(t *testing.T, stage *HostDeleteStage) {
	t.Helper()
	if err := stage.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	stage.done = true
	stage.traffic.wmu.Unlock()
}
