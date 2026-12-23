package db

import (
	"database/sql"
	"encoding/json"
	"log"
	"testing"
)

func closeDBForTest(d *DB) {
	if d == nil {
		return
	}
	if err := d.Close(); err != nil {
		log.Printf("[db-test] close DB: %v", err)
	}
}

func cleanupExec(d *DB, query string, args ...any) {
	if d == nil {
		return
	}
	if _, err := d.execBG(query, args...); err != nil {
		log.Printf("[db-test] cleanup exec: %v", err)
	}
}

func cleanupDeleteTask(d *DB, id int64) {
	if d == nil {
		return
	}
	if err := d.DeleteTask(id); err != nil {
		log.Printf("[db-test] cleanup delete task %d: %v", id, err)
	}
}

func cleanupDeleteProfile(d *DB, id int64) {
	if d == nil {
		return
	}
	if err := d.DeleteProfile(id); err != nil {
		log.Printf("[db-test] cleanup delete profile %d: %v", id, err)
	}
}

func cleanupDeleteConversation(d *DB, id int64) {
	if d == nil {
		return
	}
	if err := d.DeleteConversation(id); err != nil {
		log.Printf("[db-test] cleanup delete conversation %d: %v", id, err)
	}
}

func cleanupDeleteFinding(d *DB, id int64) {
	if d == nil {
		return
	}
	if _, err := d.DeleteFinding(id); err != nil {
		log.Printf("[db-test] cleanup delete finding %d: %v", id, err)
	}
}

func cleanupDeleteCompany(c *CompanyStore, id int64) {
	if c == nil {
		return
	}
	if err := c.DeleteCompany(id); err != nil {
		log.Printf("[db-test] cleanup delete company %d: %v", id, err)
	}
}

func cleanupDeleteAssets(a *AssetStore, ids ...int64) {
	if a == nil || len(ids) == 0 {
		return
	}
	if _, err := a.DeleteByIDs(ids); err != nil {
		log.Printf("[db-test] cleanup delete assets: %v", err)
	}
}

func cleanupDeleteAgent(d *DB, key string) {
	if d == nil {
		return
	}
	if err := d.DeleteAgent(key); err != nil {
		log.Printf("[db-test] cleanup delete agent %s: %v", key, err)
	}
}

func cleanupDeleteTaskTemplate(d *DB, id int64) {
	if d == nil {
		return
	}
	if _, err := d.DeleteTaskTemplate(id); err != nil {
		log.Printf("[db-test] cleanup delete task template %d: %v", id, err)
	}
}

func mustScan(t testing.TB, row *sql.Row, dest ...any) {
	t.Helper()
	if err := row.Scan(dest...); err != nil {
		t.Fatalf("scan row: %v", err)
	}
}

func mustMarshalJSON(t testing.TB, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return raw
}

func mustGetFinding(t testing.TB, d *DB, id int64) *Finding {
	t.Helper()
	f, err := d.GetFinding(id)
	if err != nil {
		t.Fatalf("GetFinding(%d): %v", id, err)
	}
	return f
}

func mustGetTask(t testing.TB, d *DB, id int64) *Task {
	t.Helper()
	tk, err := d.GetTask(id)
	if err != nil {
		t.Fatalf("GetTask(%d): %v", id, err)
	}
	return tk
}
