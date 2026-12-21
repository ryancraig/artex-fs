package server

import (
	"net/http"
	"regexp"
	"strconv"

	"github.com/infrashift/lantern/db"
)

// reAgentKey mirrors the agents.key DB check: lowercase letter start, then
// lowercase letters / digits / underscores.
var reAgentKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`) // semscope: allow(NASA-P10-06) compiled regexp constant

// pgReady returns the PG handle, or writes 503 and returns nil if unavailable.
func (s *Server) pg(w http.ResponseWriter) *db.DB {
	if s.m.pg == nil {
		writeErr(w, 503, "management backend data source (PostgreSQL) is not connected")
		return nil
	}
	return s.m.pg
}

func pathInt(r *http.Request, name string) (int64, bool) {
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
