package server

import (
	"encoding/json"
	"log"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/internal/assert"
)

// refreshScopeGuardToolText updates the scope-guard text of the three scope tools
// in saved rows one time. Agent bindings and enabled flags do not change.
func (s *Server) refreshScopeGuardToolText() {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	const flag = "tool_text_scope_guard_v1"
	v, ok, err := s.m.pg.GetSetting(flag)
	if err != nil {
		log.Printf("[tools] read scope guard flag: %v", err)
		return
	}
	if ok && v == "true" {
		return
	}
	guarded := map[string]bool{"add_task_scope": true, "add_company_scope": true, "list_companies": true}
	for _, seed := range agent.BuiltinToolSeeds() {
		if !guarded[seed.Key] {
			continue
		}
		schema, marshalErr := json.Marshal(seed.Schema)
		if marshalErr != nil {
			log.Printf("[tools] marshal schema %s failed: %v", seed.Key, marshalErr)
			return
		}
		if refreshErr := s.m.pg.RefreshToolDefaults(seed.Key, seed.Desc, schema); refreshErr != nil {
			log.Printf("[tools] refresh %s for scope guard failed: %v", seed.Key, refreshErr)
			return
		}
	}
	assert.That(flag != "", "scope guard flag key must not be empty")
	if setErr := s.m.pg.SetSetting(flag, "true"); setErr != nil {
		log.Printf("[tools] set scope guard flag failed: %v", setErr)
	}
}
