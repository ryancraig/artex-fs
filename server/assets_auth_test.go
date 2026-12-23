package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/infrashift/lantern/db"
)

func TestSetAssetAuthEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer closeManagerForTest(t, m)
	as := m.pg.Assets()
	defer g3Exec(t, m.pg, `DELETE FROM assets WHERE ip = '10.61.9.10' OR domain = 'authapi.example.org' OR root_domain = 'authapi.example.org'`)

	svc, err := as.UpsertOtherService(db.UpsertOtherServiceReq{IP: "10.61.9.10", Port: 445, ServiceName: "smb",
		Auth: []map[string]any{{"type": "hash", "username": "administrator", "token": "found-hash", "source": "agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "authapi.example.org"})
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	put := func(id string, body any) *httptest.ResponseRecorder {
		t.Helper()
		req := newTestRequest(t, http.MethodPut, "/api/assets/"+id+"/auth", bytes.NewReader(mustMarshal(t, body)))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.setAssetAuth(rec, req)
		return rec
	}

	// The operator adds an entry next to the one an agent found.
	rec := put(strconv.FormatInt(svc, 10), map[string]any{"auth": []map[string]any{
		{"type": "hash", "username": "administrator", "token": "found-hash", "source": "agent", "status": "valid"},
		{"username": "EXAMPLE\\svc_test", "password": "Client-Issued-1"},
	}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	assets, err := as.GetByIDs([]int64{svc})
	if err != nil || len(assets) != 1 {
		t.Fatalf("GetByIDs: %v %v", assets, err)
	}
	auth := assets[0].Auth
	if len(auth) != 2 {
		t.Fatalf("auth=%v", auth)
	}
	if auth[0]["source"] != db.AuthSourceAgent || auth[0]["status"] != "valid" {
		t.Errorf("an edited agent entry keeps its source: %v", auth[0])
	}
	if auth[1]["source"] != db.AuthSourceOperator || auth[1]["type"] != "password" {
		t.Errorf("a new entry is the operator's: %v", auth[1])
	}

	for name, tc := range map[string]struct {
		id   string
		body any
		code int
	}{
		"invalid entry":    {strconv.FormatInt(svc, 10), map[string]any{"auth": []map[string]any{{"description": "empty"}}}, http.StatusBadRequest},
		"unsupported type": {strconv.FormatInt(root, 10), map[string]any{"auth": []map[string]any{{"username": "a", "password": "b"}}}, http.StatusBadRequest},
		"missing asset":    {"-1", map[string]any{"auth": []map[string]any{{"username": "a", "password": "b"}}}, http.StatusNotFound},
		"bad id":           {"abc", map[string]any{"auth": []map[string]any{}}, http.StatusBadRequest},
	} {
		if rec := put(tc.id, tc.body); rec.Code != tc.code {
			t.Errorf("%s: status=%d want %d body=%s", name, rec.Code, tc.code, rec.Body.String())
		}
	}

	// A refused request does not change the stored credentials.
	if assets, getErr := as.GetByIDs([]int64{svc}); getErr != nil || len(assets) != 1 || len(assets[0].Auth) != 2 {
		t.Errorf("stored credentials changed by a refused request: %v %v", assets, getErr)
	}

	// An empty list clears.
	if rec := put(strconv.FormatInt(svc, 10), map[string]any{"auth": []map[string]any{}}); rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if assets, getErr := as.GetByIDs([]int64{svc}); getErr != nil || len(assets) != 1 || len(assets[0].Auth) != 0 {
		t.Errorf("credentials not cleared: %v %v", assets, getErr)
	}
}

// The console's "Add credential" posts the target together with the entry. So the
// operator can store a credential before a scan finds the service or the host.
func TestInsertAssetsCreatesTargetWithCredentials(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer closeManagerForTest(t, m)
	as := m.pg.Assets()
	defer g3Exec(t, m.pg, `DELETE FROM assets WHERE ip IN ('10.61.9.20', '10.61.9.21', '10.61.9.22')`)

	s := &Server{m: m}
	post := func(assets ...map[string]any) map[string]any {
		t.Helper()
		raw := mustMarshal(t, map[string]any{"assets": assets})
		rec := httptest.NewRecorder()
		s.insertAssets(rec, newTestRequest(t, http.MethodPost, "/api/assets", bytes.NewReader(raw)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	authOf := func(out map[string]any, index int) []map[string]any {
		t.Helper()
		results, ok := out["results"].([]any)
		if !ok || len(results) <= index {
			t.Fatalf("results=%v errors=%v", out["results"], out["errors"])
		}
		result := g3As[map[string]any](t, results[index], "result")
		id := int64(g3As[float64](t, result["id"], "result id"))
		assets, err := as.GetByIDs([]int64{id})
		if err != nil || len(assets) != 1 {
			t.Fatalf("GetByIDs: %v %v", assets, err)
		}
		return assets[0].Auth
	}

	out := post(
		map[string]any{"type": "ip", "ip": "10.61.9.20",
			"auth": []map[string]any{{"username": "EXAMPLE\\administrator", "password": "Host-Level-1"}}},
		map[string]any{"type": "service", "ip": "10.61.9.21", "port": 22, "service_name": "ssh",
			"auth": []map[string]any{{"type": "ssh_key", "username": "deploy", "token": "key-material"}}},
	)
	for i, want := range []string{"password", "ssh_key"} {
		auth := authOf(out, i)
		if len(auth) != 1 || auth[0]["type"] != want || auth[0]["source"] != db.AuthSourceOperator {
			t.Errorf("asset %d: auth=%v", i, auth)
		}
	}

	// A host that already has a credential keeps the first one when the request adds another.
	again := post(map[string]any{"type": "ip", "ip": "10.61.9.20",
		"auth": []map[string]any{{"type": "hash", "username": "administrator", "token": "nt-hash"}}})
	if auth := authOf(again, 0); len(auth) != 2 {
		t.Errorf("second credential not appended: %v", auth)
	}

	// The server refuses an invalid entry and does not create the host for it.
	bad := post(map[string]any{"type": "ip", "ip": "10.61.9.22", "auth": []map[string]any{{"description": "empty"}}})
	if errs, ok := bad["errors"].([]any); !ok || len(errs) != 1 {
		t.Errorf("want one error, got %v", bad)
	}
	var created int
	if err := m.pg.QueryRowContext(t.Context(), `SELECT count(*) FROM assets WHERE ip = '10.61.9.22'`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if created != 0 {
		t.Errorf("a host with an invalid credential must not be created, found %d rows", created)
	}
}
