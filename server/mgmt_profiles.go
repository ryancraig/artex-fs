package server

import (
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
	"github.com/infrashift/lantern/llmhttp"
)

func (s *Server) pgListProfiles(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) pgSaveProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// APIKey has json:"-" on db.LLMProfile so it is never leaked to the UI on
	// read; accept it here via a sibling field for create/update. Streaming is a
	// *bool shadowing the embedded json:"streaming": an absent field must default
	// to streaming (true), which a plain bool zero value (false = non-streaming)
	// would get wrong — legacy/partial clients that never send it stay streaming.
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
	// Output cap: a negative value is meaningless, so reset it to zero (= do not send the
	// field). The field-name switch only matters for Chat Completions: anthropic,
	// openai-responses and gemini each hard-code their field name, and storing it would only
	// mislead later readers, so it is cleared for every non-openai format. Unknown values are
	// cleared too, to avoid throwing a DB CHECK error at the user.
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
	// Editing a profile rebuilds any task pinned to it on its next round. Reapply
	// the active profile too: the global fallback and explicit task chains must
	// repopulate the same provider-cache entry and therefore share one limiter.
	s.invalidateProfileAgents()
	// Hot-apply. Not just when the ACTIVE profile changed: with failover on, any
	// profile's key/model/priority/pool_exclude edit reshapes the chain, so the
	// engine's provider has to be rebuilt either way.
	s.reapplyActiveProfile()
	writeJSON(w, 200, map[string]any{"id": id})
}

// pgGetLLMRetryPolicy returns the global retry policy (attempts + interval for each of
// the five layers). Never configured → all zeros, which the frontend shows as "Default".
func (s *Server) pgGetLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	writeJSON(w, 200, pg.LLMRetryPolicy())
}

// pgSaveLLMRetryPolicy saves the global retry policy. The three "endpoint-bound" layers
// (connect / empty response / same-provider safety window) are provider construction or
// call parameters, so after a change the cached providers must be rebuilt; the
// circuit-breaker parameters are pushed straight to the process-level Registry.
func (s *Server) pgSaveLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) pgDeleteProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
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
	// Cache invalidation also removed the active profile's shared provider entry.
	// Reapply after task-state sync so the wake-up observes the post-delete chain.
	s.reapplyActiveProfile()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) restoreTasksAfterProfileDelete(pg *db.DB) {
	for _, task := range s.m.List() {
		if taskID, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			if pt, err := pg.GetTask(taskID); err == nil && pt != nil {
				s.syncTaskLLMState(pt)
				// Deleting the active entry may advance the task to a ready successor,
				// or clear the explicit chain and restore its Agent/global fallback.
				// Resume only intents that were blocked by the exhausted chain; a
				// paused task remains paused and terminal tasks remain immutable.
				if !isTerminalStatus(task.lifecycleSnapshot().Status) && s.taskRuntimeAvailable(task, "planner", "worker") {
					if _, reopenErr := task.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota); reopenErr != nil {
						log.Printf("[llm-profile] task %s reopen quota-blocked intents after profile delete: %v", task.ID, reopenErr)
					}
				}
				task.Notify()
			}
		}
	}
}

func (s *Server) pgActivateProfile(w http.ResponseWriter, r *http.Request) {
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

// pgLLMPoolStatus reports the failover switches, the resolved chain order
// and every profile's circuit-breaker state — what the LLM page renders as the
// "failover order" strip and the per-card health badges.
func (s *Server) pgLLMPoolStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	writeJSON(w, 200, s.llmPoolStatus())
}

// pgLLMPoolReset clears a tripped profile's circuit breaker so the next call
// tries it again immediately ("Recover now"). id=0 clears every profile.
func (s *Server) pgLLMPoolReset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		ID int64 `json:"id"` // 0 / omitted = all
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

// pgListModels fetches available models from the provider's API endpoint.
// Supports OpenAI-format (GET /models), Anthropic-format (GET /v1/models), and
// Gemini-format (GET /{version}/models); for Anthropic-compatible third parties
// (e.g. DeepSeek) whose model list lives only on the OpenAI path, it falls back
// to the OpenAI endpoint at the stripped root.
func (s *Server) pgListModels(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider  string `json:"provider"` // "openai" | "anthropic" | "openai-responses" | "gemini" | "jev"
		BaseURL   string `json:"base_url"`
		APIKey    string `json:"api_key"`
		Proxy     string `json:"proxy"`
		ProfileID *int64 `json:"profile_id"` // fallback: use stored key from this profile
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ListModelsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	provider := strings.TrimSpace(req.Provider)
	// Resolve API key: form input > profile stored key (only for the profile's own endpoint & proxy).
	apiKey := strings.TrimSpace(req.APIKey)
	if req.ProfileID != nil {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if apiKey == "" {
				if !savedKeyAllowedForEndpoint(p.Format, p.BaseURL, p.Proxy, req.Provider, req.BaseURL, req.Proxy) {
					writeJSON(w, 200, map[string]any{"ok": false, "error": "re-enter api_key when changing provider, base_url, or proxy"})
					return
				}
				apiKey = p.APIKey
			}
			if strings.TrimSpace(req.BaseURL) == "" {
				req.BaseURL = p.BaseURL
			}
			if strings.TrimSpace(req.Proxy) == "" {
				req.Proxy = p.Proxy
			}
		}
	}
	if apiKey == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no API key provided"})
		return
	}

	if provider == "jev" {
		baseURL, proxy := strings.TrimSpace(req.BaseURL), strings.TrimSpace(req.Proxy)
		if req.ProfileID != nil {
			if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
				if baseURL == "" {
					baseURL = p.BaseURL
				}
				if proxy == "" {
					proxy = p.Proxy
				}
			}
		}
		models, err := (jev.Config{BaseURL: baseURL, APIKey: apiKey, Proxy: proxy}).ListModels(r.Context())
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "models": models})
		return
	}

	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")

	// Candidate endpoints to try in order. Some Anthropic-compatible providers
	// (e.g. DeepSeek) implement /v1/messages under an /anthropic path but expose
	// the model list only on their OpenAI-format path — so for anthropic we fall
	// back to the OpenAI endpoint at the stripped root.
	type candidate struct {
		url string
		hdr http.Header
	}
	bearerHdr := func() http.Header {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+apiKey)
		return h
	}
	anthropicHdr := func() http.Header {
		h := http.Header{}
		h.Set("x-api-key", apiKey)
		h.Set("anthropic-version", "2023-06-01")
		return h
	}
	geminiHdr := func() http.Header {
		h := http.Header{}
		h.Set("x-goog-api-key", apiKey)
		return h
	}

	var candidates []candidate
	switch provider {
	case "openai", "openai-responses":
		// Responses API shares the OpenAI model list at /v1/models; tolerate a full
		// endpoint URL of either format.
		if baseURL == "" {
			baseURL = "https://api.openai.com/v1"
		}
		b := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(baseURL, "/chat/completions"), "/responses"), "/")
		candidates = append(candidates, candidate{b + "/models", bearerHdr()})
	case "gemini":
		b := agent.GeminiBaseWithVersion(baseURL)
		candidates = append(candidates, candidate{b + "/models?pageSize=1000", geminiHdr()})
	default: // anthropic
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		b := strings.TrimRight(strings.TrimSuffix(baseURL, "/v1/messages"), "/")
		candidates = append(candidates, candidate{b + "/v1/models", anthropicHdr()})
		// Fallback for Anthropic-compatible third parties whose model list lives on
		// the OpenAI path: strip a trailing /anthropic and try the OpenAI endpoint.
		if root := strings.TrimRight(strings.TrimSuffix(b, "/anthropic"), "/"); root != b {
			candidates = append(candidates,
				candidate{root + "/models", bearerHdr()},
				candidate{root + "/v1/models", bearerHdr()},
			)
		}
	}

	// Build HTTP client with the same profile proxy semantics as LLM calls.
	client, err := llmhttp.NewClient(req.Proxy)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	client.Timeout = 30 * time.Second

	// Try each candidate; return the first that yields a non-empty model list.
	var lastErr string
	emptyOK := false
	for _, c := range candidates {
		httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, c.url, nil)
		if err != nil {
			lastErr = "failed to build request: " + err.Error()
			continue
		}
		httpReq.Header = c.hdr
		resp, err := client.Do(httpReq)
		if err != nil {
			lastErr = "request failed: " + err.Error()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Sprintf("API returned %d: %s", resp.StatusCode, string(body[:min(len(body), 512)]))
			continue
		}
		// OpenAI and Anthropic return {"data": [{"id": "..."},...]};
		// Gemini returns {"models": [{"name": "models/...", "supportedGenerationMethods": [...]}, ...]}.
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
			lastErr = "failed to parse response: " + err.Error()
			continue
		}
		models := make([]string, 0, len(parsed.Data)+len(parsed.Models))
		for _, m := range parsed.Data {
			if m.ID != "" {
				models = append(models, m.ID)
			}
		}
		if len(models) == 0 && len(parsed.Models) > 0 {
			for _, m := range parsed.Models {
				if len(m.SupportedGenerationMethods) > 0 && !containsString(m.SupportedGenerationMethods, "generateContent") {
					continue
				}
				id := strings.TrimPrefix(strings.TrimSpace(m.Name), "models/")
				if id != "" {
					models = append(models, id)
				}
			}
		}
		if len(models) > 0 {
			writeJSON(w, 200, map[string]any{"ok": true, "models": models})
			return
		}
		emptyOK = true // 200 but no model ids — keep trying other candidates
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

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
