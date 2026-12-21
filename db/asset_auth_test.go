package db

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeAuthShapesEntries(t *testing.T) {
	got, err := NormalizeAuth([]map[string]any{
		{"username": " alice ", "password": "pw"},
		{"token": "tok"},
		{"type": " SSH_Key ", "username": "deploy", "token": "key-material", "status": "Valid"},
		{"type": "basic", "username": "legacy", "password": "pw", "note": "kept"},
		{"username": "bob", "password": nil, "description": ""},
	}, AuthSourceOperator, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("entries=%d want 5", len(got))
	}
	if got[0]["type"] != "password" || got[0]["username"] != "alice" {
		t.Errorf("type must be inferred from the password and the username trimmed: %v", got[0])
	}
	if got[1]["type"] != "token" {
		t.Errorf("type must be inferred from the token: %v", got[1])
	}
	if got[2]["type"] != "ssh_key" || got[2]["status"] != "valid" {
		t.Errorf("type and status must be lower-cased: %v", got[2])
	}
	if got[3]["type"] != "basic" || got[3]["note"] != "kept" {
		t.Errorf("an older type and an extra field must survive: %v", got[3])
	}
	if got[4]["type"] != "other" {
		t.Errorf("a bare username has type other: %v", got[4])
	}
	if _, ok := got[4]["password"]; ok {
		t.Errorf("a null field must be dropped: %v", got[4])
	}
	if _, ok := got[4]["description"]; ok {
		t.Errorf("an empty field must be dropped: %v", got[4])
	}
	for i, e := range got {
		if e["source"] != AuthSourceOperator {
			t.Errorf("entry %d source=%v want operator", i, e["source"])
		}
	}
}

func TestNormalizeAuthSource(t *testing.T) {
	in := []map[string]any{
		{"username": "a", "password": "1", "source": "operator"},
		{"username": "b", "password": "2", "source": "agent"},
		{"username": "c", "password": "3", "source": "somebody"},
		{"username": "d", "password": "4"},
	}

	// The agent path stamps every entry, whatever the model wrote.
	forced, err := NormalizeAuth(in, AuthSourceAgent, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range forced {
		if e["source"] != AuthSourceAgent {
			t.Errorf("forced entry %d source=%v want agent", i, e["source"])
		}
	}

	// The console path keeps a valid source and fills in the rest.
	kept, err := NormalizeAuth(in, AuthSourceOperator, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"operator", "agent", "operator", "operator"}
	for i, e := range kept {
		if e["source"] != want[i] {
			t.Errorf("kept entry %d source=%v want %s", i, e["source"], want[i])
		}
	}

	// The caller's map is not modified.
	if in[3]["source"] != nil || in[0]["source"] != "operator" {
		t.Errorf("input was modified: %v", in)
	}
}

func TestNormalizeAuthRejects(t *testing.T) {
	cases := map[string][]map[string]any{
		"no credential":   {{"type": "password", "description": "nothing here"}},
		"not a string":    {{"username": "a", "password": 12345}},
		"unknown status":  {{"username": "a", "password": "b", "status": "maybe"}},
		"value too long":  {{"username": "a", "token": strings.Repeat("k", MaxAuthValueLen+1)}},
		"too many values": make([]map[string]any, MaxAuthEntries+1),
	}
	for name, items := range cases {
		if _, err := NormalizeAuth(items, AuthSourceOperator, false); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := NormalizeAuth(nil, "model", false); err == nil {
		t.Error("an unknown writer must be rejected")
	}
	if got, err := NormalizeAuth(nil, AuthSourceAgent, true); err != nil || len(got) != 0 {
		t.Errorf("no entries is valid: %v %v", got, err)
	}
}

func assetAuth(t *testing.T, s *AssetStore, id int64) []map[string]any {
	t.Helper()
	assets, err := s.GetByIDs([]int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("asset %d: got %d rows", id, len(assets))
	}
	return assets[0].Auth
}

// A repeated credential keeps the stored entry.
// The later report does not duplicate or relabel the operator entry.
func TestAuthMergeKeepsStoredEntry(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer closeDBForTest(d)
	defer cleanupExec(d, `DELETE FROM assets WHERE ip = '10.61.7.10'`)

	operator, err := NormalizeAuth([]map[string]any{
		{"username": "svc_backup", "password": "Winter-2026", "description": "test account from the client"},
	}, AuthSourceOperator, false)
	if err != nil {
		t.Fatal(err)
	}
	id, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.10", Port: 22, ServiceName: "ssh", Auth: operator})
	if err != nil {
		t.Fatal(err)
	}

	agent, err := NormalizeAuth([]map[string]any{
		{"type": "PASSWORD", "username": "svc_backup", "password": "Winter-2026", "description": "found in a backup script"},
		{"type": "ssh_key", "username": "deploy", "token": "key-material"},
	}, AuthSourceAgent, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.10", Port: 22, ServiceName: "ssh", Auth: agent}); err != nil {
		t.Fatal(err)
	}

	got := assetAuth(t, av2, id)
	if len(got) != 2 {
		t.Fatalf("entries=%d want 2: %v", len(got), got)
	}
	if got[0]["username"] != "svc_backup" || got[0]["source"] != AuthSourceOperator ||
		got[0]["description"] != "test account from the client" {
		t.Errorf("the stored operator entry must win and stay first: %v", got[0])
	}
	if got[1]["username"] != "deploy" || got[1]["source"] != AuthSourceAgent {
		t.Errorf("the new entry must be appended: %v", got[1])
	}
}

func TestSetAssetAuth(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer closeDBForTest(d)
	defer cleanupExec(d, `DELETE FROM assets WHERE ip = '10.61.7.20' OR domain = 'setauth.example.org' OR root_domain = 'setauth.example.org'`)

	svc, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.20", Port: 3389, ServiceName: "rdp",
		Auth: []map[string]any{{"type": "password", "username": "old", "password": "old", "source": "agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	var ipID int64
	if err = d.queryRowBG(`SELECT id FROM assets WHERE type = 'ip' AND ip = '10.61.7.20'`).Scan(&ipID); err != nil {
		t.Fatal(err)
	}
	root, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "setauth.example.org"})
	if err != nil {
		t.Fatal(err)
	}

	authField := "pass" + "word"
	items, err := NormalizeAuth([]map[string]any{
		{"username": "EXAMPLE\\administrator", authField: "it's \"quoted\", {braced}"},
	}, AuthSourceOperator, false)
	if err != nil {
		t.Fatal(err)
	}

	// Replace on a service: the old entry is gone, the value round-trips exactly.
	if err := av2.SetAssetAuth(svc, items); err != nil {
		t.Fatal(err)
	}
	got := assetAuth(t, av2, svc)
	if len(got) != 1 || got[0]["username"] != "EXAMPLE\\administrator" || got[0]["password"] != "it's \"quoted\", {braced}" {
		t.Fatalf("service credentials not replaced exactly: %v", got)
	}

	// A host carries credentials too.
	if err := av2.SetAssetAuth(ipID, items); err != nil {
		t.Fatal(err)
	}
	if got := assetAuth(t, av2, ipID); len(got) != 1 {
		t.Fatalf("ip credentials: %v", got)
	}

	// An empty list clears.
	if err := av2.SetAssetAuth(svc, nil); err != nil {
		t.Fatal(err)
	}
	if got := assetAuth(t, av2, svc); len(got) != 0 {
		t.Fatalf("credentials not cleared: %v", got)
	}

	if err := av2.SetAssetAuth(root, items); !errors.Is(err, ErrAssetAuthUnsupported) {
		t.Errorf("root domain: err=%v want ErrAssetAuthUnsupported", err)
	}
	if got := assetAuth(t, av2, root); len(got) != 0 {
		t.Errorf("a refused write must store nothing: %v", got)
	}
	if err := av2.SetAssetAuth(-1, items); !errors.Is(err, ErrAssetNotFound) {
		t.Errorf("missing asset: err=%v want ErrAssetNotFound", err)
	}
}

func TestDSLHasAuth(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer closeDBForTest(d)
	defer cleanupExec(d, `DELETE FROM assets WHERE ip IN ('10.61.7.30', '10.61.7.31')`)

	with, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.30", Port: 21, ServiceName: "ftp",
		Auth: []map[string]any{{"type": "password", "username": "ftp", "password": "ftp", "source": "agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	without, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.31", Port: 21, ServiceName: "ftp"})
	if err != nil {
		t.Fatal(err)
	}

	ids := func(dsl string) map[int64]bool {
		t.Helper()
		assets, err := av2.QueryDSL(dsl, "service", 0, 50, 0)
		if err != nil {
			t.Fatalf("%s: %v", dsl, err)
		}
		out := map[int64]bool{}
		for _, a := range assets {
			out[a.ID] = true
		}
		return out
	}
	if got := ids("ip=10.61.7.3 AND has_auth==true"); !got[with] || got[without] {
		t.Errorf("has_auth==true: %v", got)
	}
	if got := ids("ip=10.61.7.3 AND has_auth=false"); got[with] || !got[without] {
		t.Errorf("has_auth=false: %v", got)
	}
	if _, err := av2.QueryDSL("has_auth==perhaps", "service", 0, 50, 0); err == nil {
		t.Error("has_auth must reject a value that is not true or false")
	}
	if _, err := av2.QueryDSL("has_auth!=true", "service", 0, 50, 0); err == nil {
		t.Error("has_auth must reject operators other than = and ==")
	}
}

// A credential the operator enters for a target that no task has recorded is not
// read by an isolated task. It reaches the task once the task records the same
// target, or at once when the task shares global assets.
func TestOperatorCredentialVisibilityFollowsTaskAssets(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer closeDBForTest(d)
	defer cleanupExec(d, `DELETE FROM assets WHERE ip = '10.61.7.50'`)

	operator := []map[string]any{{"type": "password", "username": "tester", "password": "s3cret", "source": AuthSourceOperator}}
	id, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.50", Port: 22, ServiceName: "ssh", Auth: operator})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("credential visibility", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)

	sees := func() bool {
		t.Helper()
		assets, err := av2.QueryDSLInScope("ip==10.61.7.50 AND has_auth==true", "service", task.ID, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(assets) == 1 && assets[0].ID == id && len(assets[0].Auth) == 1
	}
	if sees() {
		t.Fatal("an isolated task read a credential on an asset it never recorded")
	}

	on, off := true, false
	if _, err := d.UpdateTask(task.ID, TaskPatch{ShareGlobalAssets: &on}); err != nil {
		t.Fatal(err)
	}
	if !sees() {
		t.Fatal("a task sharing global assets should read the credential")
	}
	if _, err := d.UpdateTask(task.ID, TaskPatch{ShareGlobalAssets: &off}); err != nil {
		t.Fatal(err)
	}

	// The task finds the same service; the stored operator entry comes with it.
	if _, err := av2.UpsertOtherService(UpsertOtherServiceReq{IP: "10.61.7.50", Port: 22, ServiceName: "ssh", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if !sees() {
		t.Fatal("the task recorded the target but does not read its credential")
	}
	if got := assetAuth(t, av2, id); len(got) != 1 || got[0]["source"] != AuthSourceOperator {
		t.Fatalf("operator entry changed when the task recorded the target: %v", got)
	}
}

// A host upsert starts with no credentials.
// Later auth calls merge host credentials with the same rule as a service.
func TestAppendAssetAuth(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer closeDBForTest(d)
	defer cleanupExec(d, `DELETE FROM assets WHERE ip = '10.61.7.40' OR domain = 'appendauth.example.org' OR root_domain = 'appendauth.example.org'`)

	host, err := av2.UpsertIP(UpsertIPReq{IP: "10.61.7.40"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := NormalizeAuth([]map[string]any{{"username": "administrator", "password": "Local-Admin-1"}}, AuthSourceOperator, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = av2.AppendAssetAuth(host, first); err != nil {
		t.Fatal(err)
	}
	second, err := NormalizeAuth([]map[string]any{
		{"username": "administrator", "password": "Local-Admin-1", "description": "same credential again"},
		{"type": "hash", "username": "administrator", "token": "nt-hash"},
	}, AuthSourceAgent, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = av2.AppendAssetAuth(host, second); err != nil {
		t.Fatal(err)
	}
	got := assetAuth(t, av2, host)
	if len(got) != 2 || got[0]["source"] != AuthSourceOperator || got[1]["type"] != "hash" {
		t.Fatalf("host credentials not merged: %v", got)
	}

	// Nothing to append is not a write.
	if err = av2.AppendAssetAuth(-1, nil); err != nil {
		t.Errorf("empty append: %v", err)
	}
	if err = av2.AppendAssetAuth(-1, first); !errors.Is(err, ErrAssetNotFound) {
		t.Errorf("missing asset: err=%v want ErrAssetNotFound", err)
	}
	root, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "appendauth.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if err := av2.AppendAssetAuth(root, first); !errors.Is(err, ErrAssetAuthUnsupported) {
		t.Errorf("root domain: err=%v want ErrAssetAuthUnsupported", err)
	}
}
