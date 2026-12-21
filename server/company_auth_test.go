package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
)

func TestSetCompanyAuthEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	cs := m.pg.Companies()
	name := fmt.Sprintf("cred-api-%d", time.Now().UnixNano())
	id, _, err := cs.UpsertCompany(name, "")
	if err != nil {
		t.Fatal(err)
	}
	defer cs.DeleteCompany(id)

	s := &Server{m: m}
	put := func(id string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPut, "/api/companies/"+id+"/auth", bytes.NewReader(raw))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.setCompanyAuth(rec, req)
		return rec
	}
	idText := strconv.FormatInt(id, 10)

	// Only the operator writes here, so a source sent by the client does not stick.
	rec := put(idText, map[string]any{"auth": []map[string]any{
		{"username": `EXAMPLE\svc_test`, "password": "Client-Issued-1", "source": "agent", "status": "valid"},
		{"token": "api-key-material"},
	}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	auth, err := cs.CompanyAuth(id)
	if err != nil || len(auth) != 2 {
		t.Fatalf("stored: %v %v", auth, err)
	}
	if auth[0]["source"] != db.AuthSourceOperator || auth[0]["type"] != "password" || auth[0]["status"] != "valid" {
		t.Errorf("first entry: %v", auth[0])
	}
	if auth[1]["source"] != db.AuthSourceOperator || auth[1]["type"] != "token" {
		t.Errorf("second entry: %v", auth[1])
	}

	// The console reads them back from the company list and the company itself.
	listRec := httptest.NewRecorder()
	s.listCompanies(listRec, httptest.NewRequest(http.MethodGet, "/api/companies", nil))
	var listed []struct {
		ID   int64            `json:"id"`
		Auth []map[string]any `json:"auth"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("list: %v body=%s", err, listRec.Body.String())
	}
	found := false
	for _, c := range listed {
		if c.ID == id {
			found = len(c.Auth) == 2
		}
	}
	if !found {
		t.Errorf("GET /api/companies does not carry the company's credentials")
	}
	getReq := httptest.NewRequest(http.MethodGet, "/api/companies/"+idText, nil)
	getReq.SetPathValue("id", idText)
	getRec := httptest.NewRecorder()
	s.getCompany(getRec, getReq)
	var got struct {
		Auth []map[string]any `json:"auth"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil || len(got.Auth) != 2 {
		t.Errorf("GET /api/companies/{id}: %v body=%s", err, getRec.Body.String())
	}

	for name, tc := range map[string]struct {
		id   string
		body any
		code int
	}{
		"invalid entry":   {idText, map[string]any{"auth": []map[string]any{{"description": "empty"}}}, http.StatusBadRequest},
		"missing company": {"-1", map[string]any{"auth": []map[string]any{{"username": "a", "password": "b"}}}, http.StatusNotFound},
		"bad id":          {"abc", map[string]any{"auth": []map[string]any{}}, http.StatusBadRequest},
	} {
		if rec := put(tc.id, tc.body); rec.Code != tc.code {
			t.Errorf("%s: status=%d want %d body=%s", name, rec.Code, tc.code, rec.Body.String())
		}
	}
	if auth, _ := cs.CompanyAuth(id); len(auth) != 2 {
		t.Errorf("stored credentials changed by a refused request: %v", auth)
	}

	// An empty list clears.
	if rec := put(idText, map[string]any{"auth": []map[string]any{}}); rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if auth, _ := cs.CompanyAuth(id); len(auth) != 0 {
		t.Errorf("credentials not cleared: %v", auth)
	}
}
