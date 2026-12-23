package traffic

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bulkRecord fills the index with inline bodies that make index.sqlite grow.
// Binary content type keeps them out of FTS. TestReclaimMergesFTSTombstones covers FTS.
func bulkRecord(tr *Traffic, host string, n, size int) {
	body := []byte(strings.Repeat("A", size))
	for i := 0; i < n; i++ {
		tr.record(newFlow(host, "GET", fmt.Sprintf("/blob/%d", i), nil, body,
			withRespType("application/octet-stream")))
	}
}

func TestNewIndexEnablesIncrementalVacuum(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.incrementalVacuum {
		t.Fatal("a newly created index database does not have incremental reclamation enabled")
	}
	var mode int
	if err := tr.DB().QueryRowContext(t.Context(), `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != autoVacuumIncremental {
		t.Fatalf("auto_vacuum=%d, want %d", mode, autoVacuumIncremental)
	}
}

// TestDeleteReclaimsIndexSpace checks that DeleteHostsExact returns freed SQLite pages to disk.
func TestDeleteReclaimsIndexSpace(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "bulk.example.com"
	// 30 × 200KB stays under maxInlineBody, so every body lands in SQLite.
	bulkRecord(tr, host, 30, 200*1024)
	grown := tr.indexBytes()
	if grown < 5<<20 {
		t.Fatalf("index is only %d bytes; sample too small to verify reclamation", grown)
	}

	if n, err := tr.DeleteHostsExact(context.Background(), []string{host}); err != nil || n != 30 {
		t.Fatalf("DeleteHostsExact=(%d,%v), want (30,nil)", n, err)
	}
	tr.reaping.Wait() // Reclaim runs in background chunks.

	after := tr.indexBytes()
	if after > grown/4 {
		t.Fatalf("index still occupies %d bytes after deletion (%d before); space was not returned to the filesystem", after, grown)
	}
	// A few residual pages remain normal, while most freed pages must clear.
	var free int
	if err := tr.DB().QueryRowContext(t.Context(), `PRAGMA freelist_count`).Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free > 64 {
		t.Fatalf("%d free pages are still not reclaimed", free)
	}
}

// TestReclaimMergesFTSTombstones verifies that reclaim merges contentless_delete FTS tombstones.
func TestReclaimMergesFTSTombstones(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("driver built without FTS5")
	}
	// Delete hosts in batches so tombstones spread across multiple segments.
	for round := 0; round < 4; round++ {
		host := fmt.Sprintf("fts%d.example.com", round)
		for i := 0; i < 20; i++ {
			tr.record(newFlow(host, "GET", fmt.Sprintf("/p/%d", i), nil,
				[]byte(strings.Repeat("secret token 中文正文 padding ", 200))))
		}
		if _, err := tr.DeleteHostsExact(context.Background(), []string{host}); err != nil {
			t.Fatal(err)
		}
		tr.reaping.Wait()
	}

	var exchanges, segments int
	if err := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges`).Scan(&exchanges); err != nil {
		t.Fatal(err)
	}
	if err := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM ex_fts_data`).Scan(&segments); err != nil {
		t.Fatal(err)
	}
	if exchanges != 0 {
		t.Fatalf("%d exchanges still remain", exchanges)
	}
	// A fully merged, empty contentless index keeps only its structure rows.
	if segments > 8 {
		t.Fatalf("full-text index still holds %d rows of segment data; tombstones were not merged away", segments)
	}
}

// TestReclaimOnLegacyIndexIsHarmless verifies that reclaim exits cleanly when
// auto_vacuum=0. Only a full VACUUM converts a legacy database.
func TestReclaimOnLegacyIndexIsHarmless(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o750); err != nil {
		t.Fatal(err)
	}
	// Create tables with default auto_vacuum=0 to match legacy Open output.
	legacy, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, execErr := legacy.ExecContext(t.Context(), indexSchema); execErr != nil {
		t.Fatal(execErr)
	}
	if closeErr := legacy.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	if tr.incrementalVacuum {
		t.Fatal("a legacy database must not report incremental reclamation as enabled")
	}

	const host = "legacy.example.com"
	bulkRecord(tr, host, 8, 200*1024)
	if n, delErr := tr.DeleteHostsExact(context.Background(), []string{host}); delErr != nil || n != 8 {
		t.Fatalf("DeleteHostsExact=(%d,%v), want (8,nil)", n, delErr)
	}
	tr.reaping.Wait() // Reclaim must converge within the step budget.

	// The freelist stays populated on legacy databases until full compaction runs.
	var free int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `PRAGMA freelist_count`).Scan(&free); scanErr != nil {
		t.Fatal(scanErr)
	}
	if free == 0 {
		t.Fatal("the legacy database reclaimed free pages, so the test did not really build a legacy database")
	}
}

// TestDeleteAllPurgesAndCompacts checks that DeleteAll removes all rows,
// orphaned host directories, and reclaimed index space.
func TestDeleteAllPurgesAndCompacts(t *testing.T) {
	tr, dir := openTraffic(t)
	bulkRecord(tr, "a.example.com", 10, 200*1024)
	bulkRecord(tr, "b.example.com", 10, 200*1024)
	// Record one text body for FTS and one large body to spill a blob.
	tr.record(newFlow("c.example.com", "GET", "/page", nil, []byte(strings.Repeat("secret-token ", 500))))
	tr.record(newFlow("c.example.com", "GET", "/big", nil,
		[]byte(strings.Repeat("B", maxInlineBody+1024)), withRespType("application/sql")))
	// Create an orphaned legacy directory that only DeleteAll removes.
	orphan := filepath.Join(dir, "orphan.example.com")
	if err := os.MkdirAll(orphan, 0o750); err != nil {
		t.Fatal(err)
	}
	grown := tr.indexBytes()
	if grown < 5<<20 {
		t.Fatalf("index is only %d bytes; sample too small", grown)
	}

	deleted, reclaimed, err := tr.DeleteAll(context.Background())
	if err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if deleted != 22 {
		t.Fatalf("deleted=%d, want 22", deleted)
	}
	tr.reaping.Wait()

	if reclaimed < grown/2 {
		t.Fatalf("only %d bytes reclaimed (index was %d before deletion)", reclaimed, grown)
	}
	if after := tr.indexBytes(); after > grown/8 {
		t.Fatalf("index still occupies %d bytes after clearing (%d before deletion)", after, grown)
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM exchanges`,
		`SELECT COUNT(*) FROM exchange_bodies`,
		`SELECT COUNT(*) FROM blob_refs`,
	} {
		var c int
		if scanErr := tr.DB().QueryRowContext(t.Context(), q).Scan(&c); scanErr != nil {
			t.Fatal(scanErr)
		}
		if c != 0 {
			t.Fatalf("%s = %d, want 0", q, c)
		}
	}
	if _, statErr := os.Stat(orphan); !os.IsNotExist(statErr) {
		t.Fatalf("orphaned legacy host directory was not cleaned up: %v", statErr)
	}
	// Traffic capture must continue on the compacted database file.
	tr.record(newFlow("d.example.com", "GET", "/after", nil, []byte("still recordable after clearing")))
	if n, countErr := tr.Count(context.Background()); countErr != nil || n != 1 {
		t.Fatalf("Count after clearing=(%d,%v), want (1,nil)", n, countErr)
	}
}

// TestDeleteAllConvertsLegacyIndex checks that DeleteAll runs VACUUM to enable
// incremental auto_vacuum on legacy databases.
func TestDeleteAllConvertsLegacyIndex(t *testing.T) {
	dir := t.TempDir()
	old := openLegacyIndex(t, dir)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	if tr.incrementalVacuum {
		t.Fatal("a legacy database must not report incremental reclamation as enabled")
	}

	bulkRecord(tr, "legacy.example.com", 10, 200*1024)
	if _, _, delErr := tr.DeleteAll(context.Background()); delErr != nil {
		t.Fatalf("DeleteAll: %v", delErr)
	}
	if !tr.incrementalVacuum {
		t.Fatal("the legacy database was not converted to incremental reclamation mode after clearing")
	}

	// The converted database now reclaims space when DeleteHostsExact deletes a host.
	bulkRecord(tr, "again.example.com", 10, 200*1024)
	grown := tr.indexBytes()
	if _, delErr := tr.DeleteHostsExact(context.Background(), []string{"again.example.com"}); delErr != nil {
		t.Fatal(delErr)
	}
	tr.reaping.Wait()
	if after := tr.indexBytes(); after > grown/4 {
		t.Fatalf("an ordinary deletion still did not reclaim after conversion: %d bytes (%d before deletion)", after, grown)
	}
}
