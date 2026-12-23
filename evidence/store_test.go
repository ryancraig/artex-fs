package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/traffic"
)

type blockingRestoreHook struct {
	entered chan struct{}
	release chan struct{}
}

func (h blockingRestoreHook) AfterInstall(_ context.Context) error {
	close(h.entered)
	<-h.release
	return nil
}

func evidenceFixture(t *testing.T) (*Store, db.RecordFindingInput, string) {
	t.Helper()
	dsn := os.Getenv("LANTERN_PG_DSN")
	if dsn == "" {
		t.Skip("LANTERN_PG_DSN is required for evidence integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := pg.Close(); cerr != nil {
			t.Errorf("close db: %v", cerr)
		}
	})
	task, err := pg.CreateTask("evidence integration "+t.Name(), "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, derr := pg.DeleteFindingsByTask(task.ID); derr != nil {
			t.Errorf("delete findings: %v", derr)
		}
		if derr := pg.DeleteTask(task.ID); derr != nil {
			t.Errorf("delete task: %v", derr)
		}
	})
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := tr.Close(); cerr != nil {
			t.Errorf("close traffic: %v", cerr)
		}
	})
	store := New(pg, tr, filepath.Join(dir, "evidence"))
	in := db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test", VulnClass: "TEST", Name: "Evidence fixture", Severity: "low", Summary: "local test"}
	return store, in, dir
}

func seedExchange(t *testing.T, s *Store, id string, body []byte, spill bool) {
	t.Helper()
	var blob any
	inline := body
	if spill {
		sum := sha256.Sum256(body)
		hash := hex.EncodeToString(sum[:])
		blob = hash
		path := filepath.Join(filepath.Dir(s.Dir), "traffic", "_blobs", "sha256", hash[:2], hash+".bin")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		inline = []byte("TRUNCATED PREVIEW")
	}
	_, err := s.Traffic.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'fixture.local','POST','/test',?,200,'application/octet-stream',2,?,'')`, id, time.Now().Unix(), "https://fixture.local/"+id, len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Traffic.DB().ExecContext(t.Context(), `INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,?,?, ?,?,?)`, id, "POST /test HTTP/1.1\nHost: fixture.local\n", []byte("{}"), "HTTP 200\nContent-Type: application/octet-stream\n", inline, blob)
	if err != nil {
		t.Fatal(err)
	}
}

func verifyBindingBody(t *testing.T, s *Store, findingID, bindingID int64, want []byte) {
	t.Helper()
	b, err := s.Binding(t.Context(), findingID, bindingID)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := s.OpenBody(b.Snapshot, "response")
	if err != nil {
		t.Fatal(err)
	}
	got, rerr := io.ReadAll(f)
	if cerr := f.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if rerr != nil {
		t.Fatal(rerr)
	}
	if want != nil && !bytes.Equal(got, want) {
		t.Fatal("body was truncated or changed")
	}
}

func TestEvidenceBindingLifecycle(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := t.Context()
	large := bytes.Repeat([]byte{0, 1, 2, 255, 'a', 'b'}, 180000)
	for i := range 3 {
		seedExchange(t, s, fmt.Sprint(i), large, i == 2)
	}
	refs := []db.TrafficRef{{TrafficID: "0", Role: "baseline", Note: "normal"}, {TrafficID: "1", Role: "proof", Note: "proof"}, {TrafficID: "2", Role: "verification", Note: "binary"}}
	r, err := s.Record(ctx, in, refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Traffic.Bindings) != 3 || r.Traffic.Version != 1 {
		t.Fatalf("record=%+v", r)
	}
	again, err := s.Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: "1", Note: "must not overwrite"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Bindings) != 3 || again.Version != 1 || again.Bindings[1].Note != "proof" {
		t.Fatalf("duplicate changed bindings: %+v", again)
	}
	other, err := s.Record(ctx, in, []db.TrafficRef{refs[2]})
	if err != nil {
		t.Fatal(err)
	}
	if other.Traffic.Bindings[0].SnapshotID != r.Traffic.Bindings[2].SnapshotID {
		t.Fatal("snapshot was not shared")
	}
	if _, err = s.Traffic.DeleteHost(context.Background(), "fixture.local"); err != nil {
		t.Fatal(err)
	}
	for _, binding := range r.Traffic.Bindings {
		verifyBindingBody(t, s, r.FindingID, binding.ID, large)
	}
	verifyFindingVersionChecks(t, s, r, again, other)
}

func verifyFindingVersionChecks(t *testing.T, s *Store, r *db.RecordedFinding, again *db.FindingTraffic, other *db.RecordedFinding) {
	t.Helper()
	ctx := t.Context()
	v := again.Version
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, r.NodeID, "report", &v); err != nil {
		t.Fatal(err)
	}
	note := "updated"
	if err := s.DB.EditFindingTraffic(ctx, r.FindingID, again.Bindings[0].ID, v, nil, &note, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, r.NodeID, "stale report", &v); !errors.Is(err, db.ErrEvidenceConflict) {
		t.Fatalf("stale report: %v", err)
	}
	f, err := s.DB.GetFinding(r.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Report != "report" || f.EvidenceVersion == f.ReportEvidenceVersion || f.TrafficCount != 3 {
		t.Fatalf("finding versions: %+v", f)
	}
	if err = s.DB.EditFindingTraffic(ctx, r.FindingID, again.Bindings[0].ID, v, nil, nil, true, nil); !errors.Is(err, db.ErrEvidenceConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if _, err = s.DB.SetFindingReportByNodeID(r.NodeID, "legacy report"); err != nil {
		t.Fatal(err)
	}
	f, err = s.DB.GetFinding(r.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.ReportEvidenceVersion != -1 {
		t.Fatal("legacy write claimed current evidence")
	}
	if _, err = s.DB.DeleteFinding(r.FindingID); err != nil {
		t.Fatal(err)
	}
	if err = s.Collect(ctx, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	verifyBindingBody(t, s, other.FindingID, other.Traffic.Bindings[0].ID, nil)
}

func TestEvidenceAtomicFailuresAndLegacy(t *testing.T) {
	s, in, dir := evidenceFixture(t)
	ctx := t.Context()
	seedExchange(t, s, "valid", []byte("OK"), false)
	counts := func() (findings, nodes int) {
		if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE task_id=$1`, in.TaskID).Scan(&findings); err != nil {
			t.Fatal(err)
		}
		if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'`, in.ExplorationID).Scan(&nodes); err != nil {
			t.Fatal(err)
		}
		return findings, nodes
	}
	for _, kind := range []string{"missing_id", "missing_body", "disk_failure", "database_failure"} {
		t.Run(kind, func(t *testing.T) {
			runAtomicFailureCase(t, s, in, dir, kind, counts)
		})
	}
	legacy := filepath.Join(dir, "traffic", "legacy")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "request.http"), []byte("GET / HTTP/1.1\nHost: old.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "response.http"), []byte("HTTP 200\n\nlegacy body"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Traffic.DB().ExecContext(ctx, `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('old',1,'old.local','GET','/','http://old.local/',200,'text/plain',0,11,'legacy')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "old"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(ctx, in, nil); err != nil {
		t.Fatal("legacy no-traffic report failed:", err)
	}
}

func runAtomicFailureCase(t *testing.T, s *Store, in db.RecordFindingInput, dir, kind string, counts func() (int, int)) {
	t.Helper()
	ctx := t.Context()
	input := in
	refs := []db.TrafficRef{{TrafficID: "valid"}, {TrafficID: "absent"}}
	local := *s
	switch kind {
	case "missing_body":
		seedExchange(t, s, "broken", []byte("more than preview"), false)
		if _, err := s.Traffic.DB().ExecContext(ctx, `UPDATE exchange_bodies SET resp_body=? WHERE id='broken'`, []byte("x")); err != nil {
			t.Fatal(err)
		}
		refs = []db.TrafficRef{{TrafficID: "valid"}, {TrafficID: "broken"}}
	case "disk_failure":
		local.Dir = filepath.Join(dir, "file-not-dir")
		if err := os.WriteFile(local.Dir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		refs = refs[:1]
	case "database_failure":
		input.AssetIDs = []int64{9223372036854775807}
		refs = refs[:1]
	}
	if _, err := local.Record(ctx, input, refs); err == nil {
		t.Fatal("expected failure")
	}
	if f, n := counts(); f != 0 || n != 0 {
		t.Fatalf("partial record: findings=%d nodes=%d", f, n)
	}
}

func TestEvidenceConcurrentBindAndDelete(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := t.Context()
	seedExchange(t, s, "race", bytes.Repeat([]byte("large"), 90000), true)
	r, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, berr := s.Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: "race"}})
			errs <- berr
		}()
	}
	wg.Wait()
	close(errs)
	for berr := range errs {
		if berr != nil {
			t.Fatal(berr)
		}
	}
	list, err := s.DB.GetFindingTraffic(ctx, r.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != 1 || list.Version != 1 {
		t.Fatalf("concurrent duplicates: %+v", list)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, berr := s.Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: "race"}}); berr != nil {
			_ = berr
		}
	}()
	go func() {
		defer wg.Done()
		if _, derr := s.Traffic.DeleteHost(context.Background(), "fixture.local"); derr != nil {
			_ = derr
		}
	}()
	wg.Wait()
	verifyBindingBody(t, s, r.FindingID, list.Bindings[0].ID, nil)
}

func TestEvidenceGCGraceAndActiveRestore(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := t.Context()
	seedExchange(t, s, "gc", []byte("unique unreferenced gc body"), false)
	f, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "gc"}})
	if err != nil {
		t.Fatal(err)
	}
	snap := f.Traffic.Bindings[0].Snapshot
	archive := t.TempDir()
	if err = s.CopySnapshots(ctx, []db.TrafficEvidenceSnapshot{snap}, archive); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.DeleteFinding(f.FindingID); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err = s.Collect(ctx, now); err != nil {
		t.Fatal(err)
	}
	path, err := hashPath(s.Dir, snap.RespHash)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Collect(ctx, now.Add(23*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("GC grace ignored", err)
	}
	if err = s.Collect(ctx, now.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("orphan was not collected", err)
	}
	verifyActiveRestoreLocksGC(t, s, snap, archive, path, now)
}

func verifyActiveRestoreLocksGC(t *testing.T, s *Store, snap db.TrafficEvidenceSnapshot, archive, path string, now time.Time) {
	t.Helper()
	ctx := t.Context()
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- s.WithInstalledSnapshots(ctx, []db.TrafficEvidenceSnapshot{snap}, archive, blockingRestoreHook{entered: entered, release: release})
	}()
	<-entered
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	err := s.Collect(short, now.Add(72*time.Hour))
	cancel()
	close(release)
	if err == nil {
		t.Fatal("GC entered during active restore")
	}
	if err = <-finished; err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("active restore lost body", err)
	}
	bad := snap
	bad.URL = "http://tampered.local/"
	if err = s.InstallSnapshots(ctx, []db.TrafficEvidenceSnapshot{bad}, archive); err == nil {
		t.Fatal("accepted tampered snapshot")
	}
}
