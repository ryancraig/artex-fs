package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept/jev"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/llmhttp"
)

// pgListProfiles returns the saved LLM profiles without their API keys.
func (s *Server) pgListProfiles(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ps, err := pg.ListProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": llmProfileDTOs(ps)})
}

// pgSaveProfile makes or changes one LLM profile and applies it at once.
func (s *Server) pgSaveProfile(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// APIKey has json:"-" on db.LLMProfile, so a read never sends it to the UI.
	// A sibling field gets it here for a create or an update. Streaming is a
	// *bool that hides the embedded json:"streaming" field. If the field is not
	// there, the default is streaming (true). A plain bool has the zero value
	// false (no streaming), which is wrong here. So old or partial clients that
	// never send the field keep streaming.
	var body struct {
		db.LLMProfile
		APIKey    string `json:"api_key"`
		Streaming *bool  `json:"streaming"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#LLMProfileRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	p := body.LLMProfile
	p.APIKey = body.APIKey
	p.Streaming = body.Streaming == nil || *body.Streaming
	// Output cap: a negative value is not correct, so set it to zero (do not
	// send the field). The field name switch has an effect only for Chat
	// Completions. Anthropic, openai-responses and gemini each use a fixed field
	// name, and a stored name only confuses later readers. So this code clears
	// it for each format other than openai. It clears unknown values too, so
	// the user does not get a DB CHECK error.
	if p.MaxTokens < 0 {
		p.MaxTokens = 0
	}
	if p.Format != "openai" || p.MaxTokensField != llm.MaxTokensFieldCompletion {
		p.MaxTokensField = ""
	}
	id, err := pg.SaveProfile(&p)
	if err != nil {
		if errors.Is(err, db.ErrJevProfileJudgeOnly) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	// A profile change rebuilds each task that uses it on its next round. Apply
	// the active profile again too. The global fallback and the explicit task
	// chains must fill the same provider cache entry, so they share one limiter.
	s.invalidateProfileAgents()
	// Apply the change now, also when the active profile did not change. With
	// failover on, a change to the key, model, priority or pool_exclude of any
	// profile changes the chain, so the engine must rebuild its provider.
	s.reapplyActiveProfile()
	writeJSON(w, 200, map[string]any{"id": id})
}

// pgGetLLMRetryPolicy returns the global retry policy (attempts + interval for each of
// the five layers). Never configured → all zeros, which the frontend shows as "Default".
func (s *Server) pgGetLLMRetryPolicy(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	writeJSON(w, 200, pg.LLMRetryPolicy())
}

// pgSaveLLMRetryPolicy saves the global retry policy. Three layers belong to
// an endpoint: connect, empty response, and the safety window of one provider.
// They are parameters of the provider or of the call. So after a change,
// the server must rebuild the cached providers. The server sends the circuit
// breaker parameters directly to the Registry of the process.
func (s *Server) pgSaveLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var pol db.LLMRetryPolicy
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#LLMRetryPolicyRequest", &pol); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.SetLLMRetryPolicy(pol); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.applyRetryPolicy()
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeJSON(w, 200, pg.LLMRetryPolicy())
}

// pgDeleteProfile deletes one LLM profile and updates the tasks that used it.
func (s *Server) pgDeleteProfile(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		// No profile has this ID: send the answer that the delete gives for no row.
		writeErr(w, 404, db.ErrLLMProfileNotFound.Error())
		return
	}
	if err := pg.DeleteProfileContext(r.Context(), id); err != nil {
		switch {
		case errors.Is(err, db.ErrActiveLLMProfileDelete):
			writeErr(w, 409, "the active LLM profile cannot be deleted; activate another profile first")
		case errors.Is(err, db.ErrLLMProfileReferencesChanged):
			writeErr(w, 409, "LLM profile is being modified by a task or conversation; please retry")
		case errors.Is(err, context.DeadlineExceeded):
			writeErr(w, 409, "timed out waiting for references to the LLM profile to be released; please retry")
		case errors.Is(err, db.ErrLLMProfileNotFound):
			writeErr(w, 404, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	s.invalidateProfileAgents() // drop cached agents for the removed profile
	s.llmHealth.Reset(id)       // its breaker state is meaningless now (row is FK-cascaded away)
	s.restoreTasksAfterProfileDelete(pg)
	// The cache clear also removed the shared provider entry of the active
	// profile. Apply it again after the task state sync, so the wake-up sees the
	// chain after the delete.
	s.reapplyActiveProfile()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// restoreTasksAfterProfileDelete syncs the LLM state of each task after a
// profile delete.
func (s *Server) restoreTasksAfterProfileDelete(pg *db.DB) {
	assert.That(s != nil && s.m != nil && pg != nil, "server manager and database must not be nil")
	for _, task := range s.m.List() {
		s.restoreTaskAfterProfileDelete(pg, task)
	}
}

// restoreTaskAfterProfileDelete syncs the LLM state of one task after a
// profile delete, and opens again the intents that the empty chain stopped.
func (s *Server) restoreTaskAfterProfileDelete(pg *db.DB, task *Task) {
	assert.That(s != nil && pg != nil && task != nil, "server, database, and task must not be nil")
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		return
	}
	pt, err := pg.GetTask(taskID)
	if err != nil || pt == nil {
		return
	}
	s.syncTaskLLMState(pt)
	// The delete of the active entry can move the task to a ready next entry.
	// It can also clear the explicit chain and use the Agent or global fallback.
	// Resume only the intents that the empty chain stopped. A paused task
	// stays paused, and a terminal task does not change.
	if !isTerminalStatus(task.lifecycleSnapshot().Status) && s.taskRuntimeAvailable(task, "planner", "worker") {
		if _, reopenErr := task.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota); reopenErr != nil {
			log.Printf("[llm-profile] task %s reopen quota-blocked intents after profile delete: %v", task.ID, reopenErr)
		}
	}
	task.Notify()
}

// pgActivateProfile makes one LLM profile the active profile.
func (s *Server) pgActivateProfile(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		ID int64 `json:"id"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ProfileIDRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.SetActiveProfile(body.ID); err != nil {
		if errors.Is(err, db.ErrJevProfileJudgeOnly) {
			writeErr(w, 400, err.Error())
			return
		}
		if errors.Is(err, db.ErrLLMProfileNotFound) {
			writeErr(w, 404, "LLM profile not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.invalidateProfileAgents() // active change may affect pinned-task fallbacks
	s.reapplyActiveProfile()    // switch the running engine to the newly activated profile
	writeJSON(w, 200, map[string]any{"ok": true})
}

// pgLLMPoolStatus returns the failover switches, the order of the chain, and
// the circuit breaker state of each profile. The LLM page shows them as the
// "failover order" strip and as the health badge of each card.
func (s *Server) pgLLMPoolStatus(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil, "server and writer must not be nil")
	if s.pg(w) == nil {
		return
	}
	writeJSON(w, 200, s.llmPoolStatus())
}

// pgLLMPoolReset clears the open circuit breaker of a profile, so the next call
// tries it again at once ("Recover now"). An ID of 0 clears each profile.
func (s *Server) pgLLMPoolReset(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		ID int64 `json:"id"` // 0 or no ID clears each profile
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ProfileIDRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if body.ID > 0 {
		s.llmHealth.Reset(body.ID)
	} else {
		for id := range s.llmHealth.Snapshot() {
			s.llmHealth.Reset(id)
		}
	}
	writeJSON(w, 200, s.llmPoolStatus())
}

// maxModelListBytes limits the body of a model list answer.
const maxModelListBytes = 4 << 20

// modelListRequest is the body of a model list request.
type modelListRequest struct {
	Provider  string `json:"provider"` // "openai" | "anthropic" | "openai-responses" | "gemini" | "jev"
	BaseURL   string `json:"base_url"`
	APIKey    string `json:"api_key"`
	Proxy     string `json:"proxy"`
	ProfileID *int64 `json:"profile_id"` // fallback: use the stored key of this profile
}

// modelListCandidate is one endpoint that can return the model list.
type modelListCandidate struct {
	url string
	hdr http.Header
}

// pgListModels gets the available models from the API endpoint of the provider.
// It knows the OpenAI format (GET /models), the Anthropic format (GET /v1/models)
// and the Gemini format (GET /{version}/models). Some third parties (for example
// DeepSeek) use the Anthropic format but put the model list only on the OpenAI
// path. For them, the function also tries the OpenAI endpoint at the root.
func (s *Server) pgListModels(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var req modelListRequest
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ListModelsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	provider := strings.TrimSpace(req.Provider)
	apiKey, keyErr := s.resolveModelListKey(&req)
	if keyErr != "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": keyErr})
		return
	}
	if apiKey == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no API key provided"})
		return
	}
	if provider == "jev" {
		s.listJevModels(w, r, &req, apiKey)
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	candidates := modelListCandidates(provider, baseURL, apiKey)

	// Build the HTTP client with the same proxy rules as the LLM calls.
	client, err := llmhttp.NewClient(req.Proxy)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	client.Timeout = 30 * time.Second

	models, emptyOK, lastErr := fetchModelLists(r.Context(), client, candidates)
	if len(models) > 0 {
		writeJSON(w, 200, map[string]any{"ok": true, "models": models})
		return
	}
	if emptyOK {
		writeJSON(w, 200, map[string]any{"ok": true, "models": []string{}})
		return
	}
	if lastErr == "" {
		lastErr = "no model list was returned"
	}
	writeJSON(w, 200, map[string]any{"ok": false, "error": lastErr})
}

// resolveModelListKey returns the API key for a model list request. The key in
// the form comes first. Then the stored key of the profile, but only for its
// own endpoint and proxy. It fills an empty base URL and proxy from the profile.
// A message that is not empty tells why the function cannot use the stored key.
func (s *Server) resolveModelListKey(req *modelListRequest) (apiKey, errMsg string) {
	assert.That(s != nil && req != nil, "server and request must not be nil")
	apiKey = strings.TrimSpace(req.APIKey)
	p := s.modelListProfile(req.ProfileID)
	if p == nil {
		return apiKey, ""
	}
	if apiKey == "" {
		if !savedKeyAllowedForEndpoint(p.Format, p.BaseURL, p.Proxy, req.Provider, req.BaseURL, req.Proxy) {
			return "", "re-enter api_key when changing provider, base_url, or proxy"
		}
		apiKey = p.APIKey
	}
	if strings.TrimSpace(req.BaseURL) == "" {
		req.BaseURL = p.BaseURL
	}
	if strings.TrimSpace(req.Proxy) == "" {
		req.Proxy = p.Proxy
	}
	return apiKey, ""
}

// modelListProfile returns the stored profile of a model list request, or nil
// if the request names no profile or the profile does not load.
func (s *Server) modelListProfile(id *int64) *db.LLMProfile {
	assert.That(s != nil, "server must not be nil")
	if id == nil {
		return nil
	}
	assert.That(s.m != nil, "server manager must not be nil")
	p, err := s.m.pg.ProfileByID(*id)
	if err != nil {
		log.Printf("[llm-models] load profile %d: %v", *id, err)
		return nil
	}
	return p
}

// listJevModels writes the model list of a jev endpoint.
func (s *Server) listJevModels(w http.ResponseWriter, r *http.Request, req *modelListRequest, apiKey string) {
	assert.That(s != nil && req != nil && apiKey != "", "server, request, and API key must be set")
	baseURL, proxy := strings.TrimSpace(req.BaseURL), strings.TrimSpace(req.Proxy)
	if p := s.modelListProfile(req.ProfileID); p != nil {
		baseURL = cmp.Or(baseURL, p.BaseURL)
		proxy = cmp.Or(proxy, p.Proxy)
	}
	models, err := (jev.Config{BaseURL: baseURL, APIKey: apiKey, Proxy: proxy}).ListModels(r.Context())
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "models": models})
}

// modelListCandidates returns the endpoints to try, in order. Some providers
// use the Anthropic format (for example DeepSeek). They have /v1/messages below
// an /anthropic path, but the model list only on their OpenAI path. So for
// anthropic, the list also has the OpenAI endpoint at the root.
func modelListCandidates(provider, baseURL, apiKey string) []modelListCandidate {
	assert.That(apiKey != "", "API key must not be empty")
	bearerHdr := http.Header{}
	bearerHdr.Set("Authorization", "Bearer "+apiKey)
	var candidates []modelListCandidate
	switch provider {
	case "openai", "openai-responses":
		// The Responses API shares the OpenAI model list at /v1/models. A full
		// endpoint URL of each format is also correct.
		if baseURL == "" {
			baseURL = "https://api.openai.com/v1"
		}
		b := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(baseURL, "/chat/completions"), "/responses"), "/")
		candidates = append(candidates, modelListCandidate{b + "/models", bearerHdr})
	case "gemini":
		geminiHdr := http.Header{}
		geminiHdr.Set("x-goog-api-key", apiKey)
		b := agent.GeminiBaseWithVersion(baseURL)
		candidates = append(candidates, modelListCandidate{b + "/models?pageSize=1000", geminiHdr})
	default: // anthropic
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		anthropicHdr := http.Header{}
		anthropicHdr.Set("x-api-key", apiKey)
		anthropicHdr.Set("anthropic-version", "2023-06-01")
		b := strings.TrimRight(strings.TrimSuffix(baseURL, "/v1/messages"), "/")
		candidates = append(candidates, modelListCandidate{b + "/v1/models", anthropicHdr})
		// Some third parties use the Anthropic format but have the model list on
		// the OpenAI path: remove a last /anthropic and try the OpenAI endpoint.
		if root := strings.TrimRight(strings.TrimSuffix(b, "/anthropic"), "/"); root != b {
			candidates = append(candidates,
				modelListCandidate{root + "/models", bearerHdr.Clone()},
				modelListCandidate{root + "/v1/models", bearerHdr.Clone()},
			)
		}
	}
	assert.That(len(candidates) > 0, "each provider must have a model list endpoint")
	return candidates
}

// fetchModelLists tries each candidate and returns the first model list that
// is not empty. emptyOK tells that an endpoint gave status 200 but no model.
// lastErr is the error of the last endpoint that failed.
func fetchModelLists(ctx context.Context, client *http.Client, candidates []modelListCandidate) (models []string, emptyOK bool, lastErr string) {
	assert.That(ctx != nil && client != nil, "context and client must not be nil")
	for _, c := range candidates {
		found, errMsg := fetchModelList(ctx, client, c)
		if errMsg != "" {
			lastErr = errMsg
			continue
		}
		if len(found) > 0 {
			return found, emptyOK, lastErr
		}
		emptyOK = true // status 200 but no model IDs: try the other candidates
	}
	return nil, emptyOK, lastErr
}

// fetchModelList gets the model list of one endpoint. A message that is not
// empty tells why the endpoint failed.
func fetchModelList(ctx context.Context, client *http.Client, c modelListCandidate) (models []string, errMsg string) {
	assert.That(ctx != nil && client != nil, "context and client must not be nil")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, http.NoBody)
	if err != nil {
		return nil, "failed to build request: " + err.Error()
	}
	httpReq.Header = c.hdr
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, "request failed: " + err.Error()
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxModelListBytes))
	if closeErr := resp.Body.Close(); closeErr != nil {
		log.Printf("[llm-models] close the model list answer of %s: %v", c.url, closeErr)
	}
	if readErr != nil {
		return nil, "failed to read response: " + readErr.Error()
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("API returned %d: %s", resp.StatusCode, string(body[:min(len(body), 512)]))
	}
	models, err = parseModelList(body)
	if err != nil {
		return nil, "failed to parse response: " + err.Error()
	}
	return models, ""
}

// parseModelList reads the model IDs of a model list answer. OpenAI and
// Anthropic send {"data": [{"id": "..."},...]}. Gemini sends
// {"models": [{"name": "models/...", "supportedGenerationMethods": [...]}, ...]}.
func parseModelList(body []byte) ([]string, error) {
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name                       string   `json:"name"`
			SupportedGenerationMethods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	models := make([]string, 0, len(parsed.Data)+len(parsed.Models))
	for _, m := range parsed.Data {
		if m.ID != "" {
			models = append(models, m.ID)
		}
	}
	if len(models) > 0 {
		return models, nil
	}
	for _, m := range parsed.Models {
		if len(m.SupportedGenerationMethods) > 0 && !containsString(m.SupportedGenerationMethods, "generateContent") {
			continue
		}
		if id := strings.TrimPrefix(strings.TrimSpace(m.Name), "models/"); id != "" {
			models = append(models, id)
		}
	}
	assert.That(models != nil, "model list must not be nil")
	return models, nil
}

// containsString reports if list holds target.
func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
