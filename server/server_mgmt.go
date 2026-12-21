package server

import (
	"net/http"
	"regexp"
	"strconv"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// reAgentKey mirrors the agents.key DB check: lowercase letter start, then
// lowercase letters / digits / underscores.
var reAgentKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`) // semscope: allow(NASA-P10-06) compiled regexp constant

// pg returns the PG handle, or writes 503 and returns nil when PG is not there.
func (s *Server) pg(w http.ResponseWriter) *db.DB {
	assert.That(s != nil && s.m != nil, "server and manager must not be nil")
	assert.That(w != nil, "writer must not be nil")
	if s.m.pg == nil {
		writeErr(w, 503, "management backend data source (PostgreSQL) is not connected")
		return nil
	}
	return s.m.pg
}

func pathInt(r *http.Request, name string) (int64, bool) {
	assert.That(r != nil, "request must not be nil")
	assert.That(name != "", "path value name must not be empty")
	n, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return n, err == nil
}

// ---------- tasks (delete) ----------

// ---------- agents ----------

// ---------- tools (built-in tool catalog) ----------

// ---------- skills (filesystem) ----------

// ---------- skill visibility ----------

// ---------- llm profiles ----------

// --- prompt template helpers (Go text/template + catalog whitelist) ---
