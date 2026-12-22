package traffic

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// openLegacyIndex builds the index with a plain-path DSN, pool pragmas,
// and default auto_vacuum=0.
func openLegacyIndex(t *testing.T, dir string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o750); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000"} {
		if _, execErr := old.ExecContext(t.Context(), p); execErr != nil {
			t.Fatal(execErr)
		}
	}
	if _, execErr := old.ExecContext(t.Context(), indexSchema); execErr != nil {
		t.Fatal(execErr)
	}
	return old
}

func seedLegacyUpgradeDB(t *testing.T, dir string) {
	t.Helper()
	old := openLegacyIndex(t, dir)
	if _, err := old.ExecContext(t.Context(), ftsSchema); err != nil {
		t.Fatal(err)
	}
	// Seed three legacy exchanges, with one row that has a legacy path.
	for i, row := range [][]any{
		{"1700000000-0001", "old.example.com", ""},
		{"1700000000-0002", "old.example.com", ""},
		{"1700000000-0003", "legacy.example.com", "legacy.example.com/GET/x"},
	} {
		if _, err := old.ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/x','http://x/x',200,'text/html',0,9,?)`, row[0], 1700000000+i, row[1], row[2]); err != nil {
			t.Fatal(err)
		}
		if _, err := old.ExecContext(t.Context(), `INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,'GET /x','','HTTP 200','legacy data body')`, row[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := old.ExecContext(t.Context(), `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, i+1, "legacy data body secret-token"); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestUpgradeFromOldInstall guards the upgrade path. Open opens the database
// with a file URI so per-connection pragmas work on the original file.
func TestUpgradeFromOldInstall(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "_index", "index.sqlite")
	seedLegacyUpgradeDB(t, dir)
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// Open the legacy database with the current version.
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("the new version cannot open the legacy database: %v", err)
	}
	mustCloseTraffic(t, tr)

	// 1. Open must reuse the original file.
	if st2, statErr := os.Stat(path); statErr != nil || st2.Size() == 0 {
		t.Fatalf("original index file is abnormal: size=%v err=%v", st2, statErr)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "_index"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 3 {
		for _, e := range entries {
			t.Logf("under _index: %s", e.Name())
		}
		t.Fatal("unexpected files appeared under _index; the DSN may point at a different database")
	}
	t.Logf("legacy database is %d bytes; still the same file after the new version takes over", stat.Size())

	verifyUpgradedTraffic(t, tr)
}

func verifyUpgradedTraffic(t *testing.T, tr *Traffic) {
	t.Helper()
	// 2. All legacy data is visible.
	n, err := tr.Count(context.Background())
	if err != nil || n != 3 {
		t.Fatalf("Count=(%d,%v), want (3,nil) -- legacy traffic was lost", n, err)
	}
	// 3. The legacy full-text index stays searchable.
	if tr.fts {
		rows, queryErr := tr.query("old.example.com", "", "secret-token", 0, 10)
		if queryErr != nil {
			t.Fatalf("legacy full-text search failed: %v", queryErr)
		}
		if len(rows) != 2 {
			t.Fatalf("legacy full-text search hit %d rows, want 2", len(rows))
		}
	}
	// 4. Legacy bodies stay readable.
	if _, resp, getErr := tr.Get(context.Background(), "1700000000-0001"); getErr != nil {
		t.Fatalf("failed to read a legacy body: %v", getErr)
	} else if resp == "" {
		t.Fatal("legacy response is empty")
	}
	// 5. Open does not report incremental vacuum on a legacy database.
	if tr.incrementalVacuum {
		t.Fatal("the legacy database was misjudged as having incremental reclamation enabled")
	}
	// 6. Host remove works and reclaim converges on the legacy database.
	deleted, err := tr.DeleteHostsExact(context.Background(), []string{"old.example.com"})
	if err != nil || deleted != 2 {
		t.Fatalf("DeleteHostsExact=(%d,%v), want (2,nil)", deleted, err)
	}
	tr.reaping.Wait()
	if n, countErr := tr.Count(context.Background()); countErr != nil || n != 1 {
		t.Fatalf("Count after deletion=(%d,%v), want (1,nil)", n, countErr)
	}
	// 7. The row with a legacy path stays intact.
	var legacyPath string
	if err := tr.DB().QueryRowContext(t.Context(), `SELECT path FROM exchanges`).Scan(&legacyPath); err != nil {
		t.Fatal(err)
	}
	if legacyPath == "" {
		t.Fatal("the legacy row's path was cleared")
	}
}

// TestDowngradeToOldBinary covers a rollback. An older binary can still read
// and write a database created with auto_vacuum=incremental.
func TestDowngradeToOldBinary(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.incrementalVacuum {
		t.Fatal("a new database should have incremental reclamation enabled")
	}
	bulkRecord(tr, "keep.example.com", 5, 100*1024)
	if closeErr := tr.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	old := openLegacyIndex(t, dir) // The older binary opens the database.
	t.Cleanup(func() {
		if closeErr := old.Close(); closeErr != nil {
			t.Errorf("close legacy db: %v", closeErr)
		}
	})
	var n int
	if scanErr := old.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges`).Scan(&n); scanErr != nil || n != 5 {
		t.Fatalf("the old version read (%d,%v), want (5,nil)", n, scanErr)
	}
	if _, execErr := old.ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('x',1,'new.example.com','GET','/x','http://x/x',200,'',0,0,'')`); execErr != nil {
		t.Fatalf("old-version write failed: %v", execErr)
	}
	if _, execErr := old.ExecContext(t.Context(), `DELETE FROM exchanges WHERE host='keep.example.com'`); execErr != nil {
		t.Fatalf("old-version delete failed: %v", execErr)
	}
}
