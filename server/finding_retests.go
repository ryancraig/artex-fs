package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(items != nil || len(items) == 0, "retest items must be valid")
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(f.ID == id, "finding id mismatch")
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) validateFindingRetestReady(pg *db.DB, id int64) (status int, msg string) {
	assert.That(s != nil && pg != nil && id > 0, "server, database, and finding id must be valid")
	f, err := pg.GetFinding(id)
	if err != nil {
		return 500, err.Error()
	}
	if f == nil {
		return 404, "finding not found"
	}
	return s.retestAgentReady(pg)
}

// retestAgentReady checks that the retest agent, its tools and a model are
// ready.
func (s *Server) retestAgentReady(pg *db.DB) (status int, msg string) {
	assert.That(s != nil && pg != nil, "server and database must not be nil")
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		return 500, err.Error()
	}
	if a == nil || !a.Enabled {
		return 409, "finding retest agent not found or not enabled; configure retester in Agent management"
	}
	for _, key := range retestToolKeys() {
		t, toolErr := pg.GetTool(key)
		if toolErr != nil {
			return 500, toolErr.Error()
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			return 409, "enable and bind this tool for the retest agent: " + key
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return 503, s.chatUnavailableReason()
	}
	if s.ctx.Err() != nil {
		return 503, "server is shutting down"
	}
	assert.That(a.Enabled, "retester agent must be enabled")
	return 0, ""
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes         string `json:"notes"`
		TestedVersion string `json:"tested_version"`
	}
	if !decodeConversationRequest(w, r, "#StartRetestRequest", &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes must be at most 4000 characters")
		return
	}
	if status, msg := s.validateFindingRetestReady(pg, id); status != 0 {
		writeErr(w, status, msg)
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, db.RetestInput{Notes: req.Notes, TestedVersion: req.TestedVersion})
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		assert.That(conv != nil, "a new retest has a conversation")
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	assert.That(retest != nil, "retest record must not be nil")
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// recordRetestResult is the run function of record_finding_retest_result. It
// checks the proof traffic before it saves the verdict.
func (s *Server) recordRetestResult(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	var a struct {
		Verdict         string   `json:"verdict"`
		Summary         string   `json:"summary"`
		Evidence        string   `json:"evidence"`
		ProofTrafficIDs []string `json:"proof_traffic_ids"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(a.Verdict != "", "the tool contract gives a verdict")
	r, err := s.activeRetest(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(r.StartedAt != nil, "a running retest has a start time")
	if err = s.checkRetestProof(ctx, r, a.ProofTrafficIDs); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	result := db.RetestResult{Verdict: a.Verdict, Summary: a.Summary, Evidence: a.Evidence, ProofTrafficIDs: a.ProofTrafficIDs}
	if err = s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), result); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict, "proof_traffic_ids": a.ProofTrafficIDs})
}

// retestToolKeys lists the tools that the retest agent needs.
func retestToolKeys() []string {
	return []string{"get_finding_retest_context", "replay_finding_request", "record_finding_retest_result"}
}

// findingRetestTools returns retest tools bound to the server conversation context.
func (s *Server) findingRetestTools() []actool.CoreTool {
	assert.That(s != nil, "server must not be nil")
	tools := []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the finding evidence snapshot, retest status, supplementary notes and current task constraints linked to the current retest session. Takes no parameters; can only read this session.",
			func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("The current session is not linked to a retest record; start the retest from the finding details"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				return jsonResult(map[string]any{"retest": r, "current_constraints": constraints})
			}),
		wrTool("replay_finding_request", "Send the original request of the finding again through the recording proxy, in the scope of the task. Returns the status, a preview of the response and traffic_id, the ID of the exchange that this retest recorded. Use traffic_id as proof in record_finding_retest_result. binding selects the traffic evidence of the finding; 0 is the first.",
			s.replayFindingRequest),
		wrTool("record_finding_retest_result", "Save the single verdict for the current retest session; the original finding evidence and report stay unchanged. Give proof_traffic_ids: the IDs of the traffic that this retest recorded. A fixed verdict needs at least one, and the system checks that this retest recorded it. When the session ends successfully with a fixed verdict, the system sets the finding status to fixed; other verdicts keep the original status. If it cannot be confirmed, state the blocking reason.",
			s.recordRetestResult),
	}
	assert.That(len(tools) == len(retestToolKeys()), "the retest agent must have one tool for each key")
	for i, key := range retestToolKeys() {
		assert.That(tools[i].Name() == key, "the retest tools follow the order of their keys")
	}
	return tools
}

const (
	retesterAgentName        = "Finding Retest"
	retesterAgentDescription = "Started manually from the finding details; reads the original evidence and saves an independent retest verdict."
)

func (s *Server) seedFindingRetester(ctx context.Context) error {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	if err := s.seedFindingRetestTools(); err != nil {
		return err
	}
	const flag = "finding_retester_seed_v1"
	ctx = context.WithoutCancel(ctx)
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackReviewTx(tx)
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		if upgradeErr := upgradeRetesterPrompt(ctx, tx); upgradeErr != nil {
			return upgradeErr
		}
		return tx.Commit()
	}
	if seedErr := seedFindingRetesterAgent(ctx, tx); seedErr != nil {
		return seedErr
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	assert.That(flag != "", "seed flag must not be empty")
	return tx.Commit()
}

// seedFindingRetestTools saves the retest tools and binds them to the retest agent.
func (s *Server) seedFindingRetestTools() error {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	for _, t := range s.findingRetestTools() {
		schema, err := json.Marshal(t.InputSchema())
		if err != nil {
			return err
		}
		bindings, err := json.Marshal([]string{db.FindingRetestAgentKey})
		if err != nil {
			return err
		}
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
		if t.Name() == "record_finding_retest_result" {
			if err := s.m.pg.UpgradeSystemTool(t.Name(), recordRetestDescriptionV1, t.Description(), schema); err != nil {
				return err
			}
		}
	}
	return nil
}

// recordRetestDescriptionV1 is the first built-in description of
// record_finding_retest_result. A row that still has it gets the current
// description and schema, which add the proof traffic.
const recordRetestDescriptionV1 = "Save the single verdict for the current retest session; the original finding evidence and report stay unchanged. When the session ends successfully with a fixed verdict, the system automatically sets the finding status to fixed; other verdicts keep the original status. You must provide evidence from the checks actually performed this time; if it cannot be confirmed, state the blocking reason."

// seedFindingRetesterAgent adds the retest agent and its first prompt when the agent does not exist.
func seedFindingRetesterAgent(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	var id int64
	err := tx.QueryRowContext(ctx, `INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,$2,$3,'assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey, retesterAgentName, retesterAgentDescription).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id <= 0 {
		return nil
	}
	var pid int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
	VALUES ($1,1,$2,'Built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
		return err
	}
	return nil
}

// upgradeRetesterPrompt replaces the first built-in prompt of the retest agent
// with the current one. A prompt that an operator changed stays.
func upgradeRetesterPrompt(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	var agentID int64
	var text string
	err := tx.QueryRowContext(ctx, `SELECT a.id, p.template_text FROM agents a
	JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key=$1`, db.FindingRetestAgentKey).Scan(&agentID, &text)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil || text != agent.RetesterPromptV1 {
		return err
	}
	assert.That(agentID > 0, "the agents table gives a positive id")
	assert.That(agent.RetesterDefaultPrompt != agent.RetesterPromptV1, "the upgrade changes the prompt")
	var pid int64
	if insertErr := tx.QueryRowContext(ctx, `INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
	SELECT $1, COALESCE(MAX(version),0)+1, $2, 'Built-in default: replay and proof traffic', 'system' FROM agent_prompts WHERE agent_id=$1
	RETURNING id`, agentID, agent.RetesterDefaultPrompt).Scan(&pid); insertErr != nil {
		return insertErr
	}
	_, err = tx.ExecContext(ctx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID)
	return err
}

func (s *Server) finishRetest(id int64, status, reason string) {
	assert.That(s != nil && id > 0, "server and retest id must be valid")
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		log.Printf("[retest %d] finish: %v", id, err)
	}
	assert.That(status != "", "retest status must not be empty")
}
