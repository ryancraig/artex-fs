package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

// testDB opens a DB connection and skips when PG is unavailable.
func testDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	return d
}

// callInsertAssets calls the insert_assets tool with the given payload.
func callInsertAssets(t *testing.T, ts *ToolSet, payload any) map[string]any {
	t.Helper()
	raw := mustMarshalJSON(t, payload)
	tool := ts.insertAssets()
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("insertAssets Call error: %v", err)
	}
	text := res.Flatten()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal result: %v\nraw: %s", err, text)
	}
	return out
}

func cleanupExecSQL(t *testing.T, d *db.DB, query string) {
	t.Helper()
	t.Cleanup(func() {
		if _, err := d.ExecContext(context.Background(), query); err != nil {
			t.Logf("cleanup sql: %v", err)
		}
	})
}

func mustQueryInt(t *testing.T, d *db.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("query int: %v", err)
	}
	return n
}

func mustDecodeJSONStrings(t *testing.T, raw []byte) []string {
	t.Helper()
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal string slice: %v", err)
	}
	return out
}

func assertNoInsertErrors(t *testing.T, out map[string]any) {
	t.Helper()
	if errs, ok := out["errors"].([]any); ok && len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

// TestInsertAssetsSubdomainSideEffects verifies automatic root domain and IP inserts.
func TestInsertAssetsSubdomainSideEffects(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE domain IN ('ia-sub.sideeffect-test.com','sideeffect-test.com') OR ip='7.8.9.10'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "subdomain",
				"domain":       "ia-sub.sideeffect-test.com",
				"record_type":  "A",
				"record_value": []string{"7.8.9.10"},
			},
		},
	})
	assertNoInsertErrors(t, out)
	if len(mustAsSlice(t, out["results"])) == 0 {
		t.Fatal("no results returned")
	}

	if rootCnt := mustQueryInt(t, d, `SELECT COUNT(*) FROM assets WHERE type='root_domain' AND domain='sideeffect-test.com'`); rootCnt != 1 {
		t.Errorf("side-effect: root_domain not created, got %d", rootCnt)
	}

	var ipID int64
	var boundDomains []byte
	if err := d.QueryRowContext(context.Background(), `SELECT id, array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='7.8.9.10'`).Scan(&ipID, &boundDomains); err != nil {
		t.Fatal(err)
	}
	if ipID == 0 {
		t.Error("side-effect: IP asset not created")
	}
	domains := mustDecodeJSONStrings(t, boundDomains)
	found := false
	for _, dom := range domains {
		if dom == "ia-sub.sideeffect-test.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("side-effect: bound_domains should contain subdomain, got %v", domains)
	}

	var rvRaw []byte
	if err := d.QueryRowContext(context.Background(), `SELECT array_to_json(record_value)::text FROM assets WHERE type='subdomain' AND domain='ia-sub.sideeffect-test.com'`).Scan(&rvRaw); err != nil {
		t.Fatal(err)
	}
	rv := mustDecodeJSONStrings(t, rvRaw)
	if len(rv) == 0 || rv[0] != "7.8.9.10" {
		t.Errorf("record_value stored incorrectly: %v", rv)
	}
}

// TestInsertAssetsMultiIPSubdomain verifies that multi-IP subdomains create each IP asset.
func TestInsertAssetsMultiIPSubdomain(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE domain IN ('multi.multiip-test.io','multiip-test.io') OR ip IN ('1.1.1.1','2.2.2.2')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "subdomain",
				"domain":       "multi.multiip-test.io",
				"record_type":  "A",
				"record_value": []string{"1.1.1.1", "2.2.2.2"},
			},
		},
	})
	assertNoInsertErrors(t, out)

	if mustQueryInt(t, d, `SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='1.1.1.1'`) != 1 {
		t.Error("IP 1.1.1.1 asset not created")
	}
	if mustQueryInt(t, d, `SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='2.2.2.2'`) != 1 {
		t.Error("IP 2.2.2.2 asset not created")
	}

	var rvRaw []byte
	if err := d.QueryRowContext(context.Background(), `SELECT array_to_json(record_value)::text FROM assets WHERE type='subdomain' AND domain='multi.multiip-test.io'`).Scan(&rvRaw); err != nil {
		t.Fatal(err)
	}
	rv := mustDecodeJSONStrings(t, rvRaw)
	if len(rv) != 2 {
		t.Errorf("record_value: want 2 IPs, got %v", rv)
	}
}

// TestInsertAssetsHTTPServiceTechnologies verifies HTTP service technologies and IP links.
func TestInsertAssetsHTTPServiceTechnologies(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE url='https://tech-test.example.com' OR domain IN ('tech-test.example.com','example.com') OR ip='3.4.5.6'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "service",
				"url":          "https://tech-test.example.com",
				"ip":           "3.4.5.6",
				"technologies": []string{"Nginx", "Vue.js", "Cloudflare"},
				"status_code":  200,
				"page_title":   "Tech Test Site",
			},
		},
	})
	assertNoInsertErrors(t, out)

	if techCnt := mustQueryInt(t, d, `SELECT array_length(technologies,1) FROM assets WHERE url='https://tech-test.example.com'`); techCnt != 3 {
		t.Errorf("technologies: want 3, got %d", techCnt)
	}

	assets, err := d.Assets().QueryByType("service", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found *db.Asset
	for _, a := range assets {
		if a.URL == "https://tech-test.example.com" {
			found = a
			break
		}
	}
	if found == nil {
		t.Fatal("service not found via QueryByType")
	}
	if len(found.Technologies) != 3 {
		t.Errorf("QueryByType: technologies roundtrip failed, got %v", found.Technologies)
	}

	var ipID int64
	var bdRaw []byte
	if err := d.QueryRowContext(context.Background(), `SELECT id, array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='3.4.5.6'`).Scan(&ipID, &bdRaw); err != nil {
		t.Fatal(err)
	}
	if ipID == 0 {
		t.Error("side-effect: IP asset not created for HTTP service IP")
	}
	bd := mustDecodeJSONStrings(t, bdRaw)
	hasDomain := false
	for _, dom := range bd {
		if dom == "tech-test.example.com" {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("side-effect: IP bound_domains missing service domain, got %v", bd)
	}

	if portCnt := mustQueryInt(t, d, `SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='3.4.5.6'`); portCnt == 0 {
		t.Error("side-effect: IP open_ports not set for HTTP service")
	}
}

// TestInsertAssetsOtherService verifies non-HTTP service CIDR and IP updates.
func TestInsertAssetsOtherService(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE
		(type='service' AND ip='10.20.30.40') OR
		(type='ip' AND ip='10.20.30.40') OR
		domain IN ('db.othersvc-test.com','othersvc-test.com')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "service",
				"ip":           "10.20.30.40",
				"domain":       "db.othersvc-test.com",
				"port":         3306,
				"service_name": "mysql",
			},
		},
	})
	assertNoInsertErrors(t, out)

	var cseg *string
	if err := d.QueryRowContext(context.Background(), `SELECT c_segment::text FROM assets WHERE type='service' AND ip='10.20.30.40'`).Scan(&cseg); err != nil {
		t.Fatal(err)
	}
	if cseg == nil || *cseg != "10.20.30.0/24" {
		t.Errorf("c_segment: want 10.20.30.0/24, got %v", cseg)
	}

	if portCnt := mustQueryInt(t, d, `SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='10.20.30.40'`); portCnt == 0 {
		t.Error("side-effect: IP open_ports should contain port 3306")
	}

	var bdRaw []byte
	if err := d.QueryRowContext(context.Background(), `SELECT array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='10.20.30.40'`).Scan(&bdRaw); err != nil {
		t.Fatal(err)
	}
	bd := mustDecodeJSONStrings(t, bdRaw)
	hasDomain := false
	for _, dom := range bd {
		if dom == "db.othersvc-test.com" {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("side-effect: IP bound_domains missing service domain, got %v", bd)
	}
}

// TestInsertAssetsMixedBatch verifies one batch inserts multiple asset types.
func TestInsertAssetsMixedBatch(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE
		domain IN ('batch-sub.batch-test.org','batch-test.org') OR
		ip='55.66.77.88' OR
		url='https://batch-test.org/api' OR
		(type='endpoint' AND url='https://batch-test.org/api/users')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "batch-test.org"},
			map[string]any{"type": "subdomain", "domain": "batch-sub.batch-test.org", "record_type": "A", "record_value": []string{"55.66.77.88"}},
			map[string]any{"type": "service", "url": "https://batch-test.org/api", "technologies": []string{"Go", "PostgreSQL"}, "status_code": 200},
			map[string]any{"type": "endpoint", "url": "https://batch-test.org/api/users", "method": "GET"},
		},
	})
	assertNoInsertErrors(t, out)
	if results := mustAsSlice(t, out["results"]); len(results) != 4 {
		t.Errorf("mixed batch: want 4 results, got %d", len(results))
	}

	checks := []struct {
		typ   string
		query string
	}{
		{"root_domain", `SELECT COUNT(*) FROM assets WHERE type=$1 AND domain='batch-test.org'`},
		{"subdomain", `SELECT COUNT(*) FROM assets WHERE type=$1 AND domain='batch-sub.batch-test.org'`},
		{"service", `SELECT COUNT(*) FROM assets WHERE type=$1 AND url='https://batch-test.org/api'`},
		{"endpoint", `SELECT COUNT(*) FROM assets WHERE type=$1 AND url='https://batch-test.org/api/users'`},
	}
	for _, c := range checks {
		if mustQueryInt(t, d, c.query, c.typ) != 1 {
			t.Errorf("mixed batch: %s not found in DB", c.typ)
		}
	}
}

// TestInsertAssetsDedup verifies duplicate inserts return the same asset ID.
func TestInsertAssetsDedup(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE domain='dedup-ia.deduptest.net' OR domain='deduptest.net'`)

	payload := map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "deduptest.net"},
		},
	}
	out1 := callInsertAssets(t, ts, payload)
	out2 := callInsertAssets(t, ts, payload)

	getID := func(out map[string]any) float64 {
		results := mustAsSlice(t, out["results"])
		if len(results) == 0 {
			return 0
		}
		return mustAsFloat64(t, mustAsMap(t, results[0])["id"])
	}
	id1, id2 := getID(out1), getID(out2)
	if id1 == 0 || id1 != id2 {
		t.Errorf("dedup: want same ID on double insert, got %v vs %v", id1, id2)
	}
}

// TestInsertAssetsRejectsHostnameIPPerItem checks per-item failure for hostname IPs.
func TestInsertAssetsRejectsHostnameIPPerItem(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE ip IN ('198.51.100.23','cdn.badip-test.com') OR domain='badip-test.com'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "badip-test.com"},
			map[string]any{"type": "ip", "ip": "cdn.badip-test.com"},
			map[string]any{"type": "ip", "ip": "198.51.100.23"},
		},
	})

	// Valid entries succeed even when one entry fails validation.
	if results := mustAsSlice(t, out["results"]); len(results) != 2 {
		t.Fatalf("results=%v, want the 2 valid assets", out["results"])
	}
	errsRaw := mustAsSlice(t, out["errors"])
	if len(errsRaw) != 1 {
		t.Fatalf("errors=%v, want exactly the invalid entry", out["errors"])
	}
	entry := mustAsMap(t, errsRaw[0])
	if int(mustAsFloat64(t, entry["index"])) != 1 {
		t.Fatalf("error index=%v, want 1", entry["index"])
	}
	message := mustAsString(t, entry["error"])
	for _, want := range []string{"cdn.badip-test.com", "type=subdomain", "A/AAAA"} {
		if !strings.Contains(message, want) {
			t.Fatalf("error message %q lacks %q — agent cannot act on it", message, want)
		}
	}

	if stored := mustQueryInt(t, d, `SELECT count(*) FROM assets WHERE ip='cdn.badip-test.com'`); stored != 0 {
		t.Fatalf("rejected hostname still stored in assets.ip (%d rows)", stored)
	}
}

// TestInsertAssetsStampsCredentialSource checks agent credential source and validation.
func TestInsertAssetsStampsCredentialSource(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE ip IN ('10.61.8.10', '10.61.8.11')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type": "service", "ip": "10.61.8.10", "port": 22, "service_name": "ssh",
				"auth": []any{map[string]any{
					"username": "root", "password": "toor", "status": "valid",
				}},
			},
			map[string]any{
				"type": "service", "ip": "10.61.8.11", "port": 22, "service_name": "ssh",
				"auth": []any{map[string]any{"type": "password", "description": "no secret in here"}},
			},
			map[string]any{
				"type": "service", "ip": "10.61.8.11", "port": 22, "service_name": "ssh",
				"auth": []any{map[string]any{"password": "toor", "source": "operator"}},
			},
		},
	})

	results := mustAsSlice(t, out["results"])
	if len(results) != 1 {
		t.Fatalf("results=%v errors=%v", out["results"], out["errors"])
	}
	errs := mustAsSlice(t, out["errors"])
	if len(errs) != 2 || !strings.Contains(mustAsString(t, mustAsMap(t, errs[0])["error"]), "username, password or token") {
		t.Fatalf("the empty credential must be refused with a usable message: %v", errs)
	}
	if !strings.Contains(mustAsString(t, mustAsMap(t, errs[1])["error"]), "source") {
		t.Fatalf("an agent must not set the credential source: %v", errs)
	}

	id := int64(mustAsFloat64(t, mustAsMap(t, results[0])["id"]))
	assets, err := d.Assets().GetByIDs([]int64{id})
	if err != nil || len(assets) != 1 {
		t.Fatalf("GetByIDs: %v %v", assets, err)
	}
	auth := assets[0].Auth
	if len(auth) != 1 {
		t.Fatalf("auth=%v", auth)
	}
	if auth[0]["source"] != db.AuthSourceAgent {
		t.Errorf("source=%v want agent", auth[0]["source"])
	}
	if auth[0]["type"] != "password" || auth[0]["status"] != "valid" {
		t.Errorf("entry not normalized: %v", auth[0])
	}

	if refused := mustQueryInt(t, d, `SELECT count(*) FROM assets WHERE ip = '10.61.8.11'`); refused != 0 {
		t.Errorf("a refused asset must not be stored, found %d rows", refused)
	}
}
