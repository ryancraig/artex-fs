package traffic

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestRequestHeaderLinesIncludesHost(t *testing.T) {
	req := &mproxy.Request{
		URL:    &url.URL{Host: "target.example:8443"},
		Header: http.Header{"Accept": []string{"application/json"}},
	}
	got := requestHeaderLines(req)
	if !strings.Contains(got, "Host: target.example:8443\n") {
		t.Fatalf("request headers missing Host: %q", got)
	}
	if !strings.Contains(got, "Accept: application/json\n") {
		t.Fatalf("request headers missing regular header: %q", got)
	}
}

// TestDeleteHost verifies that DeleteHost deletes matched hosts and trees
// while it leaves other hosts intact.
func TestDeleteHost(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)

	// Seed two hosts' index rows and trees directly.
	for i, h := range []string{"a.example.com", "b.example.com"} {
		id := fmt.Sprintf("1-%04d", i+1)
		exDir := filepath.Join(dir, h, "GET", id)
		if mkErr := os.MkdirAll(exDir, 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if writeErr := os.WriteFile(filepath.Join(exDir, "meta.json"), []byte(fmt.Sprintf(`{"id":%q,"host":%q}`, id, h)), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, i+1, h, "GET", "/", "http://"+h+"/", 200, "text/html", 0, 0, h+"/GET/"+id); execErr != nil {
			t.Fatal(execErr)
		}
	}

	// Partial host match "a.example" removes a.example.com and keeps b.example.com.
	n, err := tr.DeleteHost(context.Background(), "a.example")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("deleted=%d, want 1", n)
	}
	// Tree removed for the target, intact for the other host.
	if _, statErr := os.Stat(filepath.Join(dir, "a.example.com")); !os.IsNotExist(statErr) {
		t.Fatalf("a.example.com tree still exists (stat err=%v)", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "b.example.com")); statErr != nil {
		t.Fatalf("b.example.com tree removed: %v", statErr)
	}
	// Index reduced to the other host's single row.
	var c int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges`).Scan(&c); scanErr != nil {
		t.Fatal(scanErr)
	}
	if c != 1 {
		t.Fatalf("rows=%d, want 1", c)
	}
	// A pattern with no match returns zero without error.
	n, err = tr.DeleteHost(context.Background(), "nope.example")
	if err != nil || n != 0 {
		t.Fatalf("DeleteHost(missing)=%d, err=%v; want 0, nil", n, err)
	}
	// A broader pattern removes the last host too.
	if n, err = tr.DeleteHost(context.Background(), "example.com"); err != nil || n != 1 {
		t.Fatalf("DeleteHost(example.com)=%d, err=%v; want 1, nil", n, err)
	}
	c = 0
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges`).Scan(&c); scanErr == nil && c != 0 {
		t.Fatalf("rows=%d, want 0 after full sweep", c)
	}
}

// TestHosts verifies the target picker contract: distinct hosts with counts,
// most recent activity first.
func TestHosts(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	for i, row := range []struct {
		host string
		ts   int64
	}{{"old.example.com", 1}, {"new.example.com", 3}, {"old.example.com", 2}} {
		id := fmt.Sprintf("1-%04d", i+1)
		if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, row.ts, row.host, "GET", "/", "http://"+row.host+"/", 200, "text/html", 0, 0, row.host+"/GET/"+id); execErr != nil {
			t.Fatal(execErr)
		}
	}
	hosts, err := tr.Hosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts=%d, want 2", len(hosts))
	}
	// newest activity (ts=3) first
	if hosts[0].Host != "new.example.com" || hosts[0].Count != 1 {
		t.Fatalf("hosts[0]=%+v, want new.example.com/1", hosts[0])
	}
	if hosts[1].Host != "old.example.com" || hosts[1].Count != 2 {
		t.Fatalf("hosts[1]=%+v, want old.example.com/2", hosts[1])
	}
}

// TestDeleteHostsExact verifies exact host batch deletes. It keeps partial-prefix
// hosts intact, skips duplicate inputs, and removes matched trees.
func TestDeleteHostsExact(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)
	seed := func(id, h string) {
		exDir := filepath.Join(dir, h, "GET", id)
		if mkErr := os.MkdirAll(exDir, 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, 1, h, "GET", "/", "http://"+h+"/", 200, "text/html", 0, 0, h+"/GET/"+id); execErr != nil {
			t.Fatal(execErr)
		}
	}
	// "api.example.com" is a prefix of "api.example.com.cn".
	seed("1-0001", "api.example.com")
	seed("1-0002", "api.example.com.cn")
	seed("1-0003", "shop.example.com")

	// Duplicate entry in the batch must not double-delete or error.
	n, err := tr.DeleteHostsExact(context.Background(), []string{"api.example.com", "api.example.com", "shop.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted=%d, want 2", n)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "api.example.com")); !os.IsNotExist(statErr) {
		t.Fatalf("api.example.com tree still exists: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "shop.example.com")); !os.IsNotExist(statErr) {
		t.Fatalf("shop.example.com tree still exists: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "api.example.com.cn")); statErr != nil {
		t.Fatalf("api.example.com.cn removed by an exact delete that shouldn't match: %v", statErr)
	}
	var c int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges`).Scan(&c); scanErr != nil {
		t.Fatal(scanErr)
	}
	if c != 1 {
		t.Fatalf("rows=%d, want 1 (api.example.com.cn only)", c)
	}
}

func TestDeleteHostsExactReportsTreeRemovalFailure(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)

	const host = "api.example.com"
	if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"1-0001", 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/1-0001"); execErr != nil {
		t.Fatal(execErr)
	}

	notDir := filepath.Join(dir, "not-a-directory")
	if writeErr := os.WriteFile(notDir, []byte("x"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	tr.dir = notDir

	n, err := tr.DeleteHostsExact(context.Background(), []string{host})
	if err == nil {
		t.Fatal("DeleteHostsExact returned nil after traffic tree removal failed")
	}
	if n != 0 {
		t.Fatalf("deleted=%d, want 0 after atomic rollback", n)
	}
	var count int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&count); scanErr != nil || count != 1 {
		t.Fatalf("rolled-back index count=%d err=%v, want 1", count, scanErr)
	}
}

func TestDeleteHostsExactRollsBackWholeIndexBatch(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)

	for i, host := range []string{"a.example.com", "b.example.com"} {
		id := fmt.Sprintf("1-%04d", i+1)
		if mkErr := os.MkdirAll(filepath.Join(dir, host, "GET", id), 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/"+id); execErr != nil {
			t.Fatal(execErr)
		}
	}
	if _, execErr := tr.DB().ExecContext(t.Context(), `CREATE TRIGGER fail_second_host BEFORE DELETE ON exchanges
WHEN OLD.host='b.example.com' BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END`); execErr != nil {
		t.Fatal(execErr)
	}

	if n, delErr := tr.DeleteHostsExact(context.Background(), []string{"a.example.com", "b.example.com"}); delErr == nil || n != 0 {
		t.Fatalf("DeleteHostsExact failure=(%d,%v), want (0,error)", n, delErr)
	}
	var count int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges`).Scan(&count); scanErr != nil || count != 2 {
		t.Fatalf("rolled-back index count=%d err=%v, want 2", count, scanErr)
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if _, statErr := os.Stat(filepath.Join(dir, host)); statErr != nil {
			t.Fatalf("tree %s changed despite index rollback: %v", host, statErr)
		}
	}
}

func TestStageDeleteHostsExactRollbackRestoresIndexAndTree(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)

	const host = "rollback.example.com"
	const id = "1-0001"
	tree := filepath.Join(dir, host, "GET", id)
	if mkErr := os.MkdirAll(tree, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	marker := filepath.Join(tree, "request.http")
	if writeErr := os.WriteFile(marker, []byte("original"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, execErr := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/"+id); execErr != nil {
		t.Fatal(execErr)
	}

	stage, err := tr.StageDeleteHostsExact(context.Background(), []string{host})
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		t.Fatalf("staged deleted=%d, want 1", stage.Deleted())
	}
	if _, statErr := os.Stat(filepath.Join(dir, host)); !os.IsNotExist(statErr) {
		t.Fatalf("host tree was not staged: %v", statErr)
	}
	if rbErr := stage.Rollback(); rbErr != nil {
		t.Fatal(rbErr)
	}
	root, err := os.OpenRoot(tree)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Errorf("close root: %v", closeErr)
		}
	}()
	if got, readErr := root.ReadFile("request.http"); readErr != nil || string(got) != "original" {
		t.Fatalf("restored tree content=%q err=%v", got, readErr)
	}
	var count int
	if scanErr := tr.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&count); scanErr != nil || count != 1 {
		t.Fatalf("restored index count=%d err=%v, want 1", count, scanErr)
	}
}

func TestStageDeleteHostsExactRollbackReportsRestoreFailure(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)

	const host = "conflict.example.com"
	hostDir := filepath.Join(dir, host)
	if mkErr := os.MkdirAll(hostDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	stage, err := tr.StageDeleteHostsExact(context.Background(), []string{host})
	if err != nil {
		t.Fatal(err)
	}
	// Create a file at the host path so Rollback reports the rename failure.
	if writeErr := os.WriteFile(hostDir, []byte("conflict"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if rbErr := stage.Rollback(); rbErr == nil || !strings.Contains(rbErr.Error(), "restore") {
		t.Fatalf("rollback err=%v, want restore failure", rbErr)
	}
	if _, statErr := os.Stat(stage.stageDir); statErr != nil {
		t.Fatalf("staging was removed after failed restore: %v", statErr)
	}
}

// TestDeleteHostGCBlobs verifies blob GC. DeleteHost deletes unreferenced blobs
// and keeps blobs that another host still references.
func TestDeleteHostGCBlobs(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseTraffic(t, tr)

	ha := strings.Repeat("a", 64)
	hb := strings.Repeat("b", 64)
	hc := strings.Repeat("c", 64)
	blobA := createTestBlob(t, dir, "aa", ha)
	blobB := createTestBlob(t, dir, "bb", hb)
	blobC := createTestBlob(t, dir, "cc", hc)

	seedLegacyBlobHost(t, tr, dir, "1-0001", "a.example.com", ha)
	seedLegacyBlobHost(t, tr, dir, "1-0002", "b.example.com", hb)
	seedLegacyBlobHost(t, tr, dir, "1-0003", "c.example.com", hc)
	seedLegacyBlobHost(t, tr, dir, "1-0004", "d.example.com", hc)

	// Delete a: blobA becomes unreferenced; blobB and blobC stay referenced.
	if n, delErr := tr.DeleteHost(context.Background(), "a.example"); delErr != nil || n != 1 {
		t.Fatalf("DeleteHost(a.example)=%d, err=%v; want 1, nil", n, delErr)
	}
	assertPathAbsent(t, blobA, "orphaned blobA")
	assertPathExists(t, blobB, "referenced blobB")
	assertPathExists(t, blobC, "shared blobC")

	// Delete c (shares blobC with d): blobC must survive.
	if n, delErr := tr.DeleteHost(context.Background(), "c.example"); delErr != nil || n != 1 {
		t.Fatalf("DeleteHost(c.example)=%d, err=%v; want 1, nil", n, delErr)
	}
	assertPathExists(t, blobC, "shared blobC after first sharer delete")

	// Delete d: last reference disappears and GC removes blobC.
	if n, delErr := tr.DeleteHost(context.Background(), "d.example"); delErr != nil || n != 1 {
		t.Fatalf("DeleteHost(d.example)=%d, err=%v; want 1, nil", n, delErr)
	}
	assertPathAbsent(t, blobC, "blobC after last reference")
}

func createTestBlob(t *testing.T, dir, bucket, hash string) string {
	t.Helper()
	path := filepath.Join(dir, "_blobs", "sha256", bucket, bucket, hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func seedLegacyBlobHost(t *testing.T, tr *Traffic, dir, id, host, ref string) {
	t.Helper()
	exDir := filepath.Join(dir, host, "GET", id)
	if err := os.MkdirAll(exDir, 0o750); err != nil {
		t.Fatal(err)
	}
	body := "no blob"
	if ref != "" {
		body = "@blob sha256:" + ref + " (len=1)"
	}
	if err := os.WriteFile(filepath.Join(exDir, "request.http"), []byte("GET / HTTP/1.1\n\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exDir, "response.http"), []byte("HTTP 200 OK\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().ExecContext(t.Context(), `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/"+id); err != nil {
		t.Fatal(err)
	}
}

func assertPathAbsent(t *testing.T, path, label string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s still exists: %v", label, err)
	}
}

func assertPathExists(t *testing.T, path, label string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s missing: %v", label, err)
	}
}
