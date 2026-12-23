package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
)

// FormatGemini selects the native Google Gemini generateContent REST API.
const FormatGemini llm.Format = "gemini"

const (
	defaultGeminiBaseURL      = "https://generativelanguage.googleapis.com/v1beta"
	defaultGeminiModel        = "gemini-2.5-pro"
	syntheticGeminiCallPrefix = "gemini_call_"

	geminiDefaultConnectRetries = 3
	geminiDefaultEmptyRetries   = 2
	geminiSigCacheMax           = 2048
	maxGeminiSSEEvents          = 100000
	maxGeminiSSELines           = 100000
)

// NormalizeGeminiBaseURL removes a pasted Gemini endpoint suffix so callers get
// the base API URL.
func NormalizeGeminiBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "/models/"); idx >= 0 {
		s = s[:idx]
	} else {
		noQuery := s
		if q := strings.IndexByte(noQuery, '?'); q >= 0 {
			noQuery = noQuery[:q]
		}
		trimmed := strings.TrimRight(noQuery, "/")
		if strings.HasSuffix(trimmed, "/models") {
			s = strings.TrimSuffix(trimmed, "/models")
		}
	}
	out := strings.TrimRight(s, "/")
	assert.That(!strings.HasSuffix(out, "/"), "normalized Gemini base URL must not end with slash")
	return out
}

// GeminiBaseWithVersion normalizes raw, falls back to the Google AI Studio base
// URL, and appends /v1beta when no explicit API version exists.
func GeminiBaseWithVersion(raw string) string {
	base := NormalizeGeminiBaseURL(raw)
	if base == "" {
		return defaultGeminiBaseURL
	}
	if hasGeminiAPIVersion(base) {
		return base
	}
	out := base + "/v1beta"
	assert.That(strings.HasSuffix(out, "/v1beta"), "versioned Gemini URL must end with /v1beta")
	return out
}

func hasGeminiAPIVersion(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	assert.That(u != nil, "parsed URL must not be nil")
	p := strings.TrimRight(u.Path, "/")
	if p == "" {
		return false
	}
	seg := p
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		seg = p[i+1:]
	}
	assert.That(!strings.Contains(seg, "/"), "last path segment must not contain slash")
	switch strings.ToLower(seg) {
	case "v1", "v1beta", "v1alpha", "v1beta1":
		return true
	}
	return false
}

func isGeminiV1(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	assert.That(u != nil, "parsed URL must not be nil")
	p := strings.TrimRight(u.Path, "/")
	seg := p
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		seg = p[i+1:]
	}
	assert.That(!strings.Contains(seg, "/"), "last path segment must not contain slash")
	return strings.EqualFold(seg, "v1")
}

type geminiProvider struct {
	cfg     Config
	client  *http.Client
	baseURL string
	model   string
	v1      bool

	callSeq atomic.Uint64

	sigMu    sync.Mutex
	sigCache map[string]string
	sigOrder []string
}

func newGeminiProvider(cfg Config, client *http.Client) (*geminiProvider, error) {
	assert.That(client != nil, "Gemini HTTP client must not be nil")
	baseURL := GeminiBaseWithVersion(cfg.BaseURL)
	model := strings.TrimPrefix(strings.TrimSpace(cfg.Model), "models/")
	if model == "" {
		model = defaultGeminiModel
	}
	p := &geminiProvider{
		cfg:      cfg,
		client:   client,
		baseURL:  baseURL,
		model:    model,
		v1:       isGeminiV1(baseURL),
		sigCache: make(map[string]string),
	}
	assert.That(p.baseURL != "", "Gemini provider must set base URL")
	assert.That(p.model != "", "Gemini provider must set model")
	return p, nil
}

func (p *geminiProvider) endpointURL(stream bool) string {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(p.baseURL != "", "Gemini base URL must not be empty")
	assert.That(p.model != "", "Gemini model must not be empty")
	u := p.baseURL + "/models/" + url.PathEscape(p.model)
	if stream {
		out := u + ":streamGenerateContent?alt=sse"
		assert.That(strings.Contains(out, ":streamGenerateContent"), "stream endpoint mismatch")
		return out
	}
	out := u + ":generateContent"
	assert.That(strings.HasSuffix(out, ":generateContent"), "generate endpoint mismatch")
	return out
}

func (p *geminiProvider) nextCallID() string {
	assert.That(p != nil, "Gemini provider must not be nil")
	seq := p.callSeq.Add(1)
	assert.That(seq > 0, "synthetic call sequence must be positive")
	id := fmt.Sprintf("%s%d", syntheticGeminiCallPrefix, seq)
	assert.That(strings.HasPrefix(id, syntheticGeminiCallPrefix), "synthetic call ID prefix mismatch")
	return id
}

func (p *geminiProvider) rememberSignature(callID, sig string) {
	assert.That(p != nil, "Gemini provider must not be nil")
	if callID == "" || sig == "" {
		return
	}
	p.sigMu.Lock()
	defer p.sigMu.Unlock()
	if _, exists := p.sigCache[callID]; !exists {
		if len(p.sigOrder) >= geminiSigCacheMax {
			evict := p.sigOrder[0]
			p.sigOrder = p.sigOrder[1:]
			delete(p.sigCache, evict)
		}
		p.sigOrder = append(p.sigOrder, callID)
	}
	p.sigCache[callID] = sig
	assert.That(len(p.sigOrder) <= geminiSigCacheMax, "signature cache must stay bounded")
	assert.That(p.sigCache[callID] == sig, "cached thought signature mismatch")
}

func (p *geminiProvider) lookupSignature(callID string) string {
	assert.That(p != nil, "Gemini provider must not be nil")
	if callID == "" {
		return ""
	}
	p.sigMu.Lock()
	defer p.sigMu.Unlock()
	sig := p.sigCache[callID]
	assert.That(len(p.sigOrder) <= geminiSigCacheMax, "signature cache order must stay bounded")
	return sig
}

type geminiReq struct {
	SystemInstruction *geminiContent   `json:"systemInstruction,omitempty"`
	Contents          []geminiContent  `json:"contents"`
	Tools             []geminiTool     `json:"tools,omitempty"`
	GenerationConfig  *geminiGenConfig `json:"generationConfig,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string                  `json:"text,omitempty"`
	Thought          bool                    `json:"thought,omitempty"`
	ThoughtSignature string                  `json:"thoughtSignature,omitempty"`
	FunctionCall     *geminiFunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *geminiFunctionResponse `json:"functionResponse,omitempty"`
}

type geminiFunctionCall struct {
	ID   string         `json:"id,omitempty"`
	Name string         `json:"name"`
	Args map[string]any `json:"args,omitempty"`
}

type geminiFunctionResponse struct {
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

type geminiTool struct {
	FunctionDeclarations []geminiFuncDecl `json:"functionDeclarations"`
}

type geminiFuncDecl struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type geminiGenConfig struct {
	MaxOutputTokens int                   `json:"maxOutputTokens,omitempty"`
	Temperature     *float64              `json:"temperature,omitempty"`
	StopSequences   []string              `json:"stopSequences,omitempty"`
	ThinkingConfig  *geminiThinkingConfig `json:"thinkingConfig,omitempty"`
}

type geminiThinkingConfig struct {
	IncludeThoughts *bool  `json:"includeThoughts,omitempty"`
	ThinkingBudget  *int   `json:"thinkingBudget,omitempty"`
	ThinkingLevel   string `json:"thinkingLevel,omitempty"`
}

func (p *geminiProvider) buildBody(req llm.CompletionRequest) ([]byte, error) {
	assert.That(p != nil, "Gemini provider must not be nil")
	body := geminiReq{Contents: p.toGeminiContents(req.Messages)}
	if sys := joinGeminiSystem(req.System); sys != "" {
		body.SystemInstruction = &geminiContent{Parts: []geminiPart{{Text: sys}}}
	}
	if len(req.Tools) > 0 {
		decls := make([]geminiFuncDecl, 0, len(req.Tools))
		for _, t := range req.Tools {
			decls = append(decls, geminiFuncDecl{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  sanitizeGeminiTopSchema(t.InputSchema),
			})
		}
		assert.That(len(decls) == len(req.Tools), "Gemini tool declarations count mismatch")
		body.Tools = []geminiTool{{FunctionDeclarations: decls}}
	}
	body.GenerationConfig = p.buildGenConfig(req)
	raw, err := json.Marshal(body)
	assert.That(err != nil || len(raw) > 0, "marshaled Gemini request body must not be empty")
	return raw, err
}

func (p *geminiProvider) buildGenConfig(req llm.CompletionRequest) *geminiGenConfig {
	assert.That(p != nil, "Gemini provider must not be nil")
	var gc geminiGenConfig
	hasGC := false
	if req.MaxTokens > 0 {
		gc.MaxOutputTokens = req.MaxTokens
		hasGC = true
	}
	if req.Temperature != nil {
		gc.Temperature = req.Temperature
		hasGC = true
	}
	if len(req.Stop) > 0 {
		gc.StopSequences = req.Stop
		hasGC = true
	}
	if tc := p.buildThinkingConfig(req.Thinking); tc != nil {
		gc.ThinkingConfig = tc
		hasGC = true
	}
	if !hasGC {
		return nil
	}
	assert.That(hasGC, "generation config requires at least one configured field")
	return &gc
}

func (p *geminiProvider) buildThinkingConfig(reqThinking string) *geminiThinkingConfig {
	assert.That(p != nil, "Gemini provider must not be nil")
	if reqThinking == "disabled" {
		return nil
	}
	thinkingType := p.cfg.ThinkingType
	if reqThinking != "" {
		thinkingType = reqThinking
	}
	if thinkingType == "disabled" {
		zero := 0
		return &geminiThinkingConfig{ThinkingBudget: &zero}
	}
	effort := strings.ToLower(strings.TrimSpace(p.cfg.ReasoningEffort))
	if thinkingType == "" && effort == "" {
		return nil
	}
	tc := &geminiThinkingConfig{}
	if thinkingType == "enabled" {
		t := true
		tc.IncludeThoughts = &t
	}
	if effort != "" {
		applyGeminiThinkingEffort(tc, p.model, effort)
	}
	if tc.IncludeThoughts == nil && tc.ThinkingBudget == nil && tc.ThinkingLevel == "" {
		return nil
	}
	assert.That(tc.IncludeThoughts != nil || tc.ThinkingBudget != nil || tc.ThinkingLevel != "", "thinking config must specify a field")
	return tc
}

func applyGeminiThinkingEffort(tc *geminiThinkingConfig, model, effort string) {
	assert.That(tc != nil, "thinking config must not be nil")
	assert.That(effort != "", "thinking effort must not be empty")
	if isGemini25Model(model) {
		if budget, ok := gemini25EffortBudget(effort); ok {
			tc.ThinkingBudget = &budget
		}
		return
	}
	if level := gemini3EffortLevel(effort); level != "" {
		tc.ThinkingLevel = level
	}
}

func isGemini25Model(model string) bool {
	lower := strings.ToLower(model)
	res := strings.Contains(lower, "gemini-2.5")
	assert.That(!res || lower != "", "matched Gemini 2.5 model must not be empty")
	return res
}

func gemini25EffortBudget(effort string) (int, bool) {
	switch effort {
	case "low":
		return 1024, true
	case "medium":
		return 8192, true
	case "high":
		return 16384, true
	case "xhigh", "max":
		return 24576, true
	default:
		assert.That(effort != "low" && effort != "medium" && effort != "high", "known effort handled above")
		return 0, false
	}
}

func gemini3EffortLevel(effort string) string {
	switch effort {
	case "low":
		return "low"
	case "medium":
		return "medium"
	case "high", "xhigh", "max":
		return "high"
	default:
		assert.That(effort != "low" && effort != "medium" && effort != "high", "known effort handled above")
		return ""
	}
}

func joinGeminiSystem(segs []string) string {
	parts := make([]string, 0, len(segs))
	for _, s := range segs {
		if s = strings.TrimSpace(s); s != "" {
			parts = append(parts, s)
		}
	}
	assert.That(len(parts) <= len(segs), "filtered system segments cannot exceed input")
	return strings.Join(parts, "\n\n")
}

func (p *geminiProvider) wireCallID(id string) string {
	assert.That(p != nil, "Gemini provider must not be nil")
	if id == "" || p.v1 || strings.HasPrefix(id, syntheticGeminiCallPrefix) {
		return ""
	}
	assert.That(!strings.HasPrefix(id, syntheticGeminiCallPrefix), "wire call ID must not be synthetic")
	return id
}

func (p *geminiProvider) toGeminiContents(rawMsgs []llm.Message) []geminiContent {
	assert.That(p != nil, "Gemini provider must not be nil")
	msgs := llm.MessagesForAPI(rawMsgs)
	toolNames := indexGeminiToolNames(msgs)
	out := make([]geminiContent, 0, len(msgs))
	for _, m := range msgs {
		role, parts := p.convertGeminiMessage(m, toolNames)
		if role == "" || len(parts) == 0 {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Role == role {
			out[n-1].Parts = append(out[n-1].Parts, parts...)
			continue
		}
		out = append(out, geminiContent{Role: role, Parts: parts})
	}
	assert.That(len(out) <= len(msgs), "Gemini content count cannot exceed message count")
	return out
}

func indexGeminiToolNames(msgs []llm.Message) map[string]string {
	toolNames := make(map[string]string)
	seen := 0
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse && b.ID != "" && b.Name != "" {
				seen++
				toolNames[b.ID] = b.Name
			}
		}
	}
	assert.That(len(toolNames) <= seen, "indexed tool names cannot exceed tool blocks")
	return toolNames
}

func (p *geminiProvider) convertGeminiMessage(m llm.Message, toolNames map[string]string) (string, []geminiPart) {
	assert.That(p != nil, "Gemini provider must not be nil")
	switch m.Role {
	case llm.RoleAssistant:
		return "model", p.convertGeminiAssistantParts(m.Content)
	case llm.RoleUser:
		return "user", p.convertGeminiUserParts(m.Content, toolNames)
	default:
		assert.That(m.Role != llm.RoleAssistant && m.Role != llm.RoleUser, "known roles handled above")
		return "", nil
	}
}

func (p *geminiProvider) convertGeminiAssistantParts(blocks []llm.ContentBlock) []geminiPart {
	assert.That(p != nil, "Gemini provider must not be nil")
	var turnSig string
	for _, b := range blocks {
		if b.Type == llm.BlockThinking && b.Signature != "" {
			turnSig = b.Signature
		}
	}
	var parts []geminiPart
	firstCall := true
	hasCall := false
	for _, b := range blocks {
		switch b.Type {
		case llm.BlockText:
			if b.Text != "" {
				parts = append(parts, geminiPart{Text: b.Text})
			}
		case llm.BlockToolUse:
			sig := p.lookupSignature(b.ID)
			if sig == "" && firstCall && turnSig != "" {
				sig = turnSig
			}
			firstCall = false
			hasCall = true
			parts = append(parts, geminiPart{
				ThoughtSignature: sig,
				FunctionCall: &geminiFunctionCall{
					ID:   p.wireCallID(b.ID),
					Name: b.Name,
					Args: decodeGeminiArgs(b.Input),
				},
			})
		}
	}
	if !hasCall && turnSig != "" && len(parts) > 0 {
		parts[len(parts)-1].ThoughtSignature = turnSig
	}
	return parts
}

func (p *geminiProvider) convertGeminiUserParts(blocks []llm.ContentBlock, toolNames map[string]string) []geminiPart {
	assert.That(p != nil, "Gemini provider must not be nil")
	var fnResps, textParts []geminiPart
	for _, b := range blocks {
		switch b.Type {
		case llm.BlockToolResult:
			name := toolNames[b.ToolUseID]
			if name == "" {
				continue
			}
			txt := flattenGeminiText(b.Content)
			payload := map[string]any{"output": txt}
			if b.IsError {
				payload = map[string]any{"error": txt}
			}
			fnResps = append(fnResps, geminiPart{
				FunctionResponse: &geminiFunctionResponse{
					ID:       p.wireCallID(b.ToolUseID),
					Name:     name,
					Response: payload,
				},
			})
		case llm.BlockText:
			if b.Text != "" {
				textParts = append(textParts, geminiPart{Text: b.Text})
			}
		}
	}
	return append(fnResps, textParts...)
}

func flattenGeminiText(blocks []llm.ContentBlock) string {
	var sb strings.Builder
	for _, b := range blocks {
		if b.Type == llm.BlockText {
			sb.WriteString(b.Text)
		}
	}
	out := sb.String()
	assert.That(len(out) == sb.Len(), "flattened text length must match builder")
	return out
}

func decodeGeminiArgs(raw json.RawMessage) map[string]any {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return map[string]any{}
	}
	assert.That(m != nil, "decoded Gemini args map must not be nil")
	return m
}

func marshalGeminiArgs(args map[string]any) string {
	if len(args) == 0 {
		return "{}"
	}
	b, err := json.Marshal(args)
	if err != nil || len(b) == 0 {
		return "{}"
	}
	out := string(b)
	assert.That(out != "", "marshaled Gemini args must not be empty")
	return out
}

type geminiResp struct {
	Candidates []struct {
		Content struct {
			Role  string       `json:"role"`
			Parts []geminiPart `json:"parts"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback *struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	UsageMetadata *geminiUsage `json:"usageMetadata"`
	Error         *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

type geminiUsage struct {
	PromptTokenCount        int `json:"promptTokenCount"`
	CandidatesTokenCount    int `json:"candidatesTokenCount"`
	ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	CachedContentTokenCount int `json:"cachedContentTokenCount"`
}

func (u geminiUsage) norm() llm.Usage {
	out := llm.Usage{
		InputTokens:     u.PromptTokenCount,
		OutputTokens:    u.CandidatesTokenCount + u.ThoughtsTokenCount,
		CacheReadTokens: u.CachedContentTokenCount,
	}
	assert.That(out.InputTokens == u.PromptTokenCount, "normalized input tokens mismatch")
	assert.That(out.OutputTokens == u.CandidatesTokenCount+u.ThoughtsTokenCount, "normalized output tokens mismatch")
	return out
}

func mapGeminiFinish(reason string, hasToolCall bool) string {
	if reason == "MAX_TOKENS" {
		return "max_tokens"
	}
	if hasToolCall {
		return "tool_use"
	}
	assert.That(reason != "MAX_TOKENS" && !hasToolCall, "default finish requires non-max-tokens and no tool call")
	return "end_turn"
}

func isGeminiEmptyRetryable(stopReason string) bool {
	res := stopReason == "end_turn" || stopReason == ""
	assert.That(!res || stopReason == "end_turn" || stopReason == "", "retryable stop reason invariant")
	return res
}

func (p *geminiProvider) doRequest(ctx context.Context, endpoint string, body []byte, accept string) (*http.Response, error) {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(endpoint != "", "Gemini endpoint must not be empty")
	retries := geminiConnectRetries(p.cfg.Retry.ConnectAttempts)
	assert.That(retries >= 0, "connect retry count must be non-negative")
	for attempt := 0; attempt <= retries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("x-goog-api-key", p.cfg.APIKey)
		req.Header.Set("accept", accept)

		resp, err := p.client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		retryable := (err != nil && ctx.Err() == nil) || (err == nil && isGeminiRetryableStatus(resp.StatusCode))
		if attempt >= retries || !retryable {
			return nil, formatGeminiRequestError(resp, err)
		}
		closeGeminiBody(resp)
		if !geminiBackoffSleep(ctx, geminiRetryDelay(attempt, p.cfg.Retry.ConnectInterval)) {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("gemini: request retries exhausted")
}

func formatGeminiRequestError(resp *http.Response, err error) error {
	if err != nil {
		return err
	}
	assert.That(resp != nil, "non-error HTTP response must not be nil")
	assert.That(resp.Body != nil, "non-error HTTP response must carry body")
	data, readErr := io.ReadAll(resp.Body)
	closeGeminiBody(resp)
	if readErr != nil {
		return fmt.Errorf("gemini: status %d (read body: %w)", resp.StatusCode, readErr)
	}
	return fmt.Errorf("gemini: status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
}

func closeGeminiBody(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	assert.That(resp.Body != nil, "response body must not be nil before close")
	if err := resp.Body.Close(); err != nil {
		log.Printf("[gemini] close response body: %v", err)
	}
}

func geminiConnectRetries(n int) int {
	if n == 0 {
		return geminiDefaultConnectRetries
	}
	if n < 0 {
		return 0
	}
	assert.That(n > 0, "positive connect retry count expected")
	return n
}

func geminiEmptyRetries(n int) int {
	if n == 0 {
		return geminiDefaultEmptyRetries
	}
	if n < 0 {
		return 0
	}
	assert.That(n > 0, "positive empty retry count expected")
	return n
}

func isGeminiRetryableStatus(code int) bool {
	assert.That(code >= 0, "HTTP status code must be non-negative")
	switch code {
	case http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	return false
}

func geminiRetryDelay(attempt int, fixed time.Duration) time.Duration {
	assert.That(attempt >= 0, "retry attempt must be non-negative")
	if fixed > 0 {
		return fixed
	}
	d := 500 * time.Millisecond * (1 << attempt)
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	assert.That(d > 0 && d <= 8*time.Second, "retry delay must stay bounded")
	return d
}

func geminiBackoffSleep(ctx context.Context, d time.Duration) bool {
	assert.That(ctx != nil, "context must not be nil")
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type geminiStreamSink interface {
	Yield(llm.StreamEvent, error) bool
}

type geminiStreamOutcome struct {
	usage           llm.Usage
	rawFinish       string
	blockReason     string
	hasToolCall     bool
	emitted         bool
	consumerStopped bool
	streamErr       error
}

type geminiYieldAdapter struct {
	// semscope: allow(NASA-P10-09) Go iter.Seq2 yield required by norma/llm.Provider
	fn func(llm.StreamEvent, error) bool
}

func (a geminiYieldAdapter) Yield(ev llm.StreamEvent, err error) bool {
	assert.That(a.fn != nil, "yield adapter callback must not be nil")
	return a.fn(ev, err)
}

func (p *geminiProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	assert.That(p != nil && ctx != nil, "Gemini provider and context required")
	// semscope: allow(NASA-P10-09) Go iter.Seq2 yield required by norma/llm.Provider
	return func(yield func(llm.StreamEvent, error) bool) {
		p.runStream(ctx, req, geminiYieldAdapter{fn: yield})
	}
}

func (p *geminiProvider) runStream(ctx context.Context, req llm.CompletionRequest, sink geminiStreamSink) {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(sink != nil, "stream sink must not be nil")
	body, err := p.buildBody(req)
	if err != nil {
		sink.Yield(llm.StreamEvent{}, err)
		return
	}
	endpoint := p.endpointURL(true)
	maxEmpty := geminiEmptyRetries(p.cfg.Retry.EmptyAttempts)
	for attempt := 0; attempt <= maxEmpty; attempt++ {
		resp, reqErr := p.doRequest(ctx, endpoint, body, "text/event-stream")
		if reqErr != nil {
			sink.Yield(llm.StreamEvent{}, reqErr)
			return
		}
		out := p.consumeSSEStream(resp.Body, sink)
		closeGeminiBody(resp)
		if p.finishStreamAttempt(ctx, out, attempt, maxEmpty, sink) {
			return
		}
	}
}

func (p *geminiProvider) finishStreamAttempt(ctx context.Context, out geminiStreamOutcome, attempt, maxEmpty int, sink geminiStreamSink) bool {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(sink != nil, "stream sink must not be nil")
	assert.That(attempt >= 0, "attempt index must be non-negative")
	assert.That(maxEmpty >= 0, "empty retry limit must be non-negative")
	if out.consumerStopped {
		return true
	}
	if out.streamErr != nil {
		sink.Yield(llm.StreamEvent{}, out.streamErr)
		return true
	}
	if !out.emitted && out.blockReason != "" {
		sink.Yield(llm.StreamEvent{}, fmt.Errorf("gemini: prompt blocked (%s)", out.blockReason))
		return true
	}
	if !out.emitted && out.rawFinish == "MALFORMED_FUNCTION_CALL" {
		sink.Yield(llm.StreamEvent{}, fmt.Errorf("gemini: malformed function call"))
		return true
	}
	stopReason := mapGeminiFinish(out.rawFinish, out.hasToolCall)
	if !out.emitted && isGeminiEmptyRetryable(stopReason) && attempt < maxEmpty {
		if !geminiBackoffSleep(ctx, geminiRetryDelay(attempt, p.cfg.Retry.EmptyInterval)) {
			sink.Yield(llm.StreamEvent{}, ctx.Err())
			return true
		}
		return false
	}
	if !sink.Yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stopReason, Usage: out.usage}, nil) {
		return true
	}
	sink.Yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	return true
}

func (p *geminiProvider) consumeSSEStream(body io.Reader, sink geminiStreamSink) geminiStreamOutcome {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(body != nil, "SSE body reader must not be nil")
	assert.That(sink != nil, "stream sink must not be nil")
	scan := newGeminiSSEScanner(body)
	var out geminiStreamOutcome
	for n := 0; n < maxGeminiSSEEvents; n++ {
		data, serr := scan.next()
		if errors.Is(serr, io.EOF) {
			break
		}
		if serr != nil {
			out.streamErr = serr
			break
		}
		data = strings.TrimSpace(data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var chunk geminiResp
		if json.Unmarshal([]byte(data), &chunk) != nil {
			continue
		}
		if !p.applyStreamChunk(&chunk, &out, sink) {
			break
		}
	}
	return out
}

func (p *geminiProvider) applyStreamChunk(chunk *geminiResp, out *geminiStreamOutcome, sink geminiStreamSink) bool {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(chunk != nil, "stream chunk must not be nil")
	assert.That(out != nil && sink != nil, "stream outcome and sink required")
	if chunk.Error != nil && (chunk.Error.Message != "" || chunk.Error.Code != 0) {
		out.streamErr = fmt.Errorf("gemini: %s", chunk.Error.Message)
		return false
	}
	if chunk.UsageMetadata != nil {
		out.usage = chunk.UsageMetadata.norm()
	}
	if len(chunk.Candidates) == 0 {
		if chunk.PromptFeedback != nil && chunk.PromptFeedback.BlockReason != "" {
			out.blockReason = chunk.PromptFeedback.BlockReason
		}
		return true
	}
	cand := chunk.Candidates[0]
	if cand.FinishReason != "" {
		out.rawFinish = cand.FinishReason
	}
	for _, part := range cand.Content.Parts {
		if !p.emitStreamPart(part, out, sink) {
			out.consumerStopped = true
			return false
		}
	}
	return true
}

func (p *geminiProvider) emitStreamPart(part geminiPart, out *geminiStreamOutcome, sink geminiStreamSink) bool {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(out != nil, "stream outcome must not be nil")
	assert.That(sink != nil, "stream sink must not be nil")
	switch {
	case part.Thought:
		if part.Text != "" {
			out.emitted = true
			if !sink.Yield(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: part.Text}, nil) {
				return false
			}
		}
		if part.ThoughtSignature != "" {
			return sink.Yield(llm.StreamEvent{Type: llm.SEThinkingSignature, Text: part.ThoughtSignature}, nil)
		}
		return true
	case part.FunctionCall != nil:
		return p.emitStreamFunctionCall(part, out, sink)
	default:
		if part.ThoughtSignature != "" && !sink.Yield(llm.StreamEvent{Type: llm.SEThinkingSignature, Text: part.ThoughtSignature}, nil) {
			return false
		}
		if part.Text != "" {
			out.emitted = true
			return sink.Yield(llm.StreamEvent{Type: llm.SETextDelta, Text: part.Text}, nil)
		}
		return true
	}
}

func (p *geminiProvider) emitStreamFunctionCall(part geminiPart, out *geminiStreamOutcome, sink geminiStreamSink) bool {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(part.FunctionCall != nil, "function call part must not be nil")
	assert.That(out != nil, "stream outcome must not be nil")
	assert.That(sink != nil, "stream sink must not be nil")
	callID := part.FunctionCall.ID
	if callID == "" {
		callID = p.nextCallID()
	}
	assert.That(callID != "", "emitted function call ID must not be empty")
	if part.ThoughtSignature != "" {
		p.rememberSignature(callID, part.ThoughtSignature)
		if !sink.Yield(llm.StreamEvent{Type: llm.SEThinkingSignature, Text: part.ThoughtSignature}, nil) {
			return false
		}
	}
	out.emitted = true
	out.hasToolCall = true
	if !sink.Yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: callID, ToolName: part.FunctionCall.Name}, nil) {
		return false
	}
	return sink.Yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: marshalGeminiArgs(part.FunctionCall.Args)}, nil)
}

func (p *geminiProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	assert.That(p != nil, "Gemini provider must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	body, err := p.buildBody(req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	endpoint := p.endpointURL(false)
	maxEmpty := geminiEmptyRetries(p.cfg.Retry.EmptyAttempts)
	assert.That(maxEmpty >= 0, "empty retry limit must be non-negative")
	for attempt := 0; attempt <= maxEmpty; attempt++ {
		resp, reqErr := p.doRequest(ctx, endpoint, body, "application/json")
		if reqErr != nil {
			return llm.Message{}, "", llm.Usage{}, reqErr
		}
		raw, rerr := io.ReadAll(resp.Body)
		closeGeminiBody(resp)
		if rerr != nil {
			return llm.Message{}, "", llm.Usage{}, rerr
		}
		msg, stop, usage, perr := p.parseResponse(raw)
		if perr != nil {
			return llm.Message{}, "", llm.Usage{}, perr
		}
		if len(msg.Content) == 0 && isGeminiEmptyRetryable(stop) && attempt < maxEmpty {
			if !geminiBackoffSleep(ctx, geminiRetryDelay(attempt, p.cfg.Retry.EmptyInterval)) {
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
			continue
		}
		return msg, stop, usage, nil
	}
	return llm.Message{Role: llm.RoleAssistant}, "end_turn", llm.Usage{}, nil
}

func (p *geminiProvider) parseResponse(raw []byte) (llm.Message, string, llm.Usage, error) {
	assert.That(p != nil, "Gemini provider must not be nil")
	var r geminiResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("gemini: decode response: %w (body: %s)", err, clipBody(string(raw)))
	}
	if r.Error != nil && (r.Error.Message != "" || r.Error.Code != 0) {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("gemini: %s", r.Error.Message)
	}
	var usage llm.Usage
	if r.UsageMetadata != nil {
		usage = r.UsageMetadata.norm()
	}
	if len(r.Candidates) == 0 {
		if r.PromptFeedback != nil && r.PromptFeedback.BlockReason != "" {
			return llm.Message{}, "", usage, fmt.Errorf("gemini: prompt blocked (%s)", r.PromptFeedback.BlockReason)
		}
		return llm.Message{Role: llm.RoleAssistant}, "end_turn", usage, nil
	}
	cand := r.Candidates[0]
	blocks, hasToolCall := p.parseResponseParts(cand.Content.Parts)
	if len(blocks) == 0 && cand.FinishReason == "MALFORMED_FUNCTION_CALL" {
		return llm.Message{}, "", usage, fmt.Errorf("gemini: malformed function call")
	}
	stop := mapGeminiFinish(cand.FinishReason, hasToolCall)
	assert.That(stop != "", "mapped Gemini finish reason must not be empty")
	return llm.Message{Role: llm.RoleAssistant, Content: blocks}, stop, usage, nil
}

func (p *geminiProvider) parseResponseParts(parts []geminiPart) ([]llm.ContentBlock, bool) {
	assert.That(p != nil, "Gemini provider must not be nil")
	var blocks []llm.ContentBlock
	hasToolCall := false
	lastThinkingIdx := -1
	for _, part := range parts {
		switch {
		case part.Thought:
			if part.Text != "" {
				blocks = append(blocks, llm.ContentBlock{
					Type:      llm.BlockThinking,
					Thinking:  part.Text,
					Signature: part.ThoughtSignature,
				})
				lastThinkingIdx = len(blocks) - 1
			} else if part.ThoughtSignature != "" && lastThinkingIdx >= 0 {
				blocks[lastThinkingIdx].Signature = part.ThoughtSignature
			}
		case part.FunctionCall != nil:
			blocks = append(blocks, p.buildToolUseBlock(part, blocks, lastThinkingIdx))
			hasToolCall = true
		default:
			if part.ThoughtSignature != "" && lastThinkingIdx >= 0 && blocks[lastThinkingIdx].Signature == "" {
				blocks[lastThinkingIdx].Signature = part.ThoughtSignature
			}
			if part.Text != "" {
				blocks = append(blocks, llm.TextBlock(part.Text))
			}
		}
	}
	assert.That(!hasToolCall || len(blocks) > 0, "tool call response must include blocks")
	return blocks, hasToolCall
}

func (p *geminiProvider) buildToolUseBlock(part geminiPart, blocks []llm.ContentBlock, lastThinkingIdx int) llm.ContentBlock {
	assert.That(p != nil && part.FunctionCall != nil, "provider and function call part required")
	callID := part.FunctionCall.ID
	if callID == "" {
		callID = p.nextCallID()
	}
	assert.That(callID != "", "tool use block call ID must not be empty")
	if part.ThoughtSignature != "" {
		p.rememberSignature(callID, part.ThoughtSignature)
		if lastThinkingIdx >= 0 && blocks[lastThinkingIdx].Signature == "" {
			blocks[lastThinkingIdx].Signature = part.ThoughtSignature
		}
	}
	return llm.ContentBlock{
		Type:  llm.BlockToolUse,
		ID:    callID,
		Name:  part.FunctionCall.Name,
		Input: json.RawMessage(marshalGeminiArgs(part.FunctionCall.Args)),
	}
}

type geminiSSEScanner struct {
	r *bufio.Reader
}

func newGeminiSSEScanner(body io.Reader) *geminiSSEScanner {
	assert.That(body != nil, "SSE response body must not be nil")
	sc := &geminiSSEScanner{r: bufio.NewReaderSize(body, 64*1024)}
	assert.That(sc.r != nil, "SSE buffered reader must not be nil")
	return sc
}

func (s *geminiSSEScanner) next() (string, error) {
	assert.That(s != nil, "SSE scanner must not be nil")
	assert.That(s.r != nil, "SSE scanner reader must not be nil")
	var buf bytes.Buffer
	for n := 0; n < maxGeminiSSELines; n++ {
		line, err := s.r.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return strings.TrimRight(buf.String(), "\n"), nil
			}
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if buf.Len() > 0 {
				return strings.TrimRight(buf.String(), "\n"), nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			d := strings.TrimPrefix(line[len("data:"):], " ")
			buf.WriteString(d)
			buf.WriteByte('\n')
		}
	}
	return "", fmt.Errorf("gemini: SSE frame exceeded line limit")
}
