// Package agent connects LLM-driven planner, worker, main, and chat agents
// to the asset and task graph stores.
package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/refusal"
	"github.com/infrashift/lantern/llmhttp"
	"github.com/infrashift/lantern/llmrec"
)

// Config defines LLM endpoint, credential, rate limit, and retry settings.
type Config struct {
	Format           llm.Format
	Jev              bool
	BaseURL          string
	APIKey           string
	Model            string
	Proxy            string
	RatePerSecond    float64
	RatePerMinute    float64
	ContextWindowK   int
	ThinkingType     string
	ReasoningEffort  string
	Stream           bool
	MaxTokens        int
	MaxTokensField   string
	SessionHeaderKey string
	Retry            RetryConfig
}

// RetryConfig holds connection, empty-response, and stream retry settings.
type RetryConfig struct {
	ConnectAttempts int
	ConnectInterval time.Duration
	EmptyAttempts   int
	EmptyInterval   time.Duration
	StreamAttempts  int
	StreamInterval  time.Duration
}

const (
	defaultWindowK = 200
	minWindowK     = 32
	maxWindowK     = 1000
)

// CompactionWindow returns the clamped model context window in tokens.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	tokens := k * 1000
	assert.That(tokens >= minWindowK*1000, "compaction window must meet minimum")
	assert.That(tokens <= maxWindowK*1000, "compaction window must not exceed maximum")
	return tokens
}

func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	cfg := &compaction.Config{ContextWindow: windowTokens}
	assert.That(cfg.ContextWindow > 0, "compaction context window must be positive")
	assert.That(cfg.ContextWindow == windowTokens, "compaction context window mismatch")
	return cfg
}

// FromEnv resolves LLM provider configuration from environment variables.
func FromEnv() (Config, bool) {
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")
	geminiKey := os.Getenv("GEMINI_API_KEY")
	if geminiKey == "" {
		geminiKey = os.Getenv("GOOGLE_API_KEY")
	}
	prov := resolveEnvProvider(os.Getenv("LANTERN_LLM_PROVIDER"), anthKey, oaiKey, geminiKey)
	if prov == "" {
		return Config{}, false
	}
	c := Config{
		BaseURL: os.Getenv("LANTERN_LLM_BASE_URL"),
		Model:   os.Getenv("LANTERN_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("LANTERN_LLM_PROXY")),
		Stream:  !isFalsy(os.Getenv("LANTERN_LLM_STREAM")),
	}
	applyEnvProviderDefaults(&c, prov, anthKey, oaiKey, geminiKey)
	if c.APIKey == "" {
		return Config{}, false
	}
	assert.That(c.Model != "", "resolved env config must set model")
	assert.That(c.APIKey != "", "resolved env config must set API key")
	return c, true
}

func resolveEnvProvider(explicit, anthKey, oaiKey, geminiKey string) string {
	if explicit != "" {
		return explicit
	}
	switch {
	case anthKey != "":
		return "anthropic"
	case oaiKey != "":
		return "openai"
	case geminiKey != "":
		return "gemini"
	default:
		assert.That(anthKey == "" && oaiKey == "" && geminiKey == "", "no provider key present")
		return ""
	}
}

func applyEnvProviderDefaults(c *Config, prov, anthKey, oaiKey, geminiKey string) {
	assert.That(c != nil, "config pointer must not be nil")
	assert.That(prov != "", "provider name must not be empty")
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	case "gemini":
		c.Format = FormatGemini
		c.BaseURL = NormalizeGeminiBaseURL(c.BaseURL)
		c.APIKey = geminiKey
		if c.Model == "" {
			c.Model = defaultGeminiModel
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	assert.That(c.Model != "", "provider default model must not be empty")
}

// ConfigFrom builds a normalized Config from explicit provider fields.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true,
	}
	switch strings.TrimSpace(provider) {
	case "jev":
		c.Jev = true
		if c.Model == "" {
			c.Model = "jev-latest"
		}
	case "openai":
		c.Format = llm.FormatOpenAI
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	case "gemini":
		c.Format = FormatGemini
		c.BaseURL = NormalizeGeminiBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = defaultGeminiModel
		}
	default:
		c.Format = llm.FormatAnthropic
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	assert.That(c.Model != "", "ConfigFrom must set a non-empty model")
	return c
}

func isFalsy(s string) bool {
	norm := strings.ToLower(strings.TrimSpace(s))
	switch norm {
	case "0", "false", "off", "no":
		return true
	}
	assert.That(norm != "0" && norm != "false", "falsy values return above")
	return false
}

// Provider returns the canonical provider name string for c.
func (c Config) Provider() string {
	if c.Jev {
		return "jev"
	}
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	case FormatGemini:
		return "gemini"
	}
	assert.That(!c.Jev && c.Format != FormatGemini, "default provider falls back to anthropic")
	return "anthropic"
}

// NewProvider builds an LLM provider with a fresh RequestLimiter.
func (c Config) NewProvider() (llm.Provider, error) {
	limiter := &RequestLimiter{}
	assert.That(limiter != nil, "request limiter must not be nil")
	return c.NewProviderWithLimiter(limiter)
}

// NewProviderWithLimiter builds an LLM provider backed by limiter.
func (c Config) NewProviderWithLimiter(limiter *RequestLimiter) (llm.Provider, error) {
	if c.Jev {
		return nil, fmt.Errorf("jev system one can only be used as the intercept verdict model, not as a chat provider")
	}
	client, err := quotaAwareHTTPClient(c.Proxy, c.SessionHeaderKey)
	if err != nil {
		return nil, err
	}
	assert.That(client != nil, "quota-aware HTTP client must not be nil")
	return c.newProvider(client, limiter)
}

func (c Config) newProvider(client *http.Client, limiter *RequestLimiter) (llm.Provider, error) {
	assert.That(client != nil, "HTTP client must not be nil")
	if limiter == nil {
		limiter = &RequestLimiter{}
	}
	if err := limiter.configure(c.RatePerSecond, c.RatePerMinute); err != nil {
		return nil, err
	}
	client.Transport = rateLimitedTransport{base: client.Transport, limiter: limiter}
	if c.Format == llm.FormatAnthropic {
		client.Transport = refusal.Transport{Base: client.Transport}
		if isClaudeModel(c.Model) {
			client.Transport = autoCacheTransport{base: client.Transport}
		}
	}
	if c.Format == FormatGemini {
		return newGeminiProvider(c, client)
	}
	var rules claudeRules
	if c.Format == llm.FormatAnthropic {
		rules = claudeRulesFor(c.Model, c.ReasoningEffort)
	}
	lc := llm.Config{
		Format:                c.Format,
		BaseURL:               c.BaseURL,
		APIKey:                c.APIKey,
		Model:                 c.Model,
		HTTPClient:            client,
		ThinkingType:          rules.thinking(c.ThinkingType),
		ReasoningEffort:       c.ReasoningEffort,
		MaxTokensField:        c.MaxTokensField,
		MaxRetries:            c.Retry.ConnectAttempts,
		RetryInterval:         c.Retry.ConnectInterval,
		EmptyResponseRetries:  c.Retry.EmptyAttempts,
		EmptyResponseInterval: c.Retry.EmptyInterval,
	}
	assert.That(lc.HTTPClient != nil, "provider HTTP client must not be nil")
	prov, err := llm.NewProvider(lc)
	if err != nil || c.Format != llm.FormatAnthropic {
		return prov, err
	}
	return claudeCompat{inner: prov, rules: rules, model: c.Model}, nil
}

const (
	nonFailoverHTTPStatusPattern = `(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`
	transientQuotaLimitPattern   = `(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`
)

// IsQuotaExhaustedMessage reports whether message signals an account credit,
// account, or plan quota limit rather than a transient rate limit.
func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	if matchRegex(nonFailoverHTTPStatusPattern, message) {
		return false
	}
	if matchRegex(transientQuotaLimitPattern, message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"quota has been exhausted", "exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"gousagelimiterror", "usage limit reached", "usage_limit_reached",
		"usage limit exceeded", "exceeded your usage limit", "reached your usage limit",
		"余额不足", "额度不足", "额度已用尽", "欠费",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

func matchRegex(pattern, text string) bool {
	assert.That(pattern != "", "regex pattern must not be empty")
	re, err := regexp.Compile(pattern)
	assert.That(err == nil, "static regex pattern must compile")
	if err != nil {
		return false
	}
	return re.MatchString(text)
}

type quotaAwareTransport struct {
	base             http.RoundTripper
	sessionHeaderKey string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	assert.That(t.base != nil, "base transport must not be nil")
	assert.That(req != nil, "HTTP request must not be nil")
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	capt := llmrec.CaptureFrom(req.Context())
	if capt != nil {
		capt.SetRequest(requestBodySnapshot(req))
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	if capt != nil {
		resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		log.Printf("[llm] close 429 response body: %v", closeErr)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr == nil && IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	assert.That(resp.Body != nil, "rewrapped 429 body must not be nil")
	return resp, nil
}

func requestBodySnapshot(req *http.Request) string {
	assert.That(req != nil, "HTTP request must not be nil")
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer func() {
		if closeErr := rc.Close(); closeErr != nil {
			log.Printf("[llm] close request body snapshot: %v", closeErr)
		}
	}()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey string) (*http.Client, error) {
	client, err := llmhttp.NewClient(proxy)
	if err != nil {
		return nil, err
	}
	client.Transport = quotaAwareTransport{base: client.Transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey)}
	assert.That(client.Transport != nil, "quota-aware transport must not be nil")
	return client, nil
}

func logTestConnection(c Config, capt *llmrec.Capture) {
	assert.That(capt != nil, "connection capture must not be nil")
	attempts := capt.RoundTrips()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s — no HTTP request was sent (failed at config resolution or while connecting)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s — attempt %d/%d HTTP %d\nResponse body: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	const maxBody = 4096
	if len(s) > maxBody {
		out := s[:maxBody] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
		assert.That(out != "", "clipped body must not be empty")
		return out
	}
	assert.That(len(s) <= maxBody, "unclipped body must stay within maxBody")
	return s
}

// TestConnection sends one minimal model request to verify provider config.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	assert.That(ctx != nil, "context must not be nil")
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:               prov,
		Tools:                  []actool.CoreTool{},
		DisableBackgroundTasks: true,
		SystemPrompt:           []string{"You are a connection test. Just output the two characters OK - no thinking, no explanation, nothing else."},
		PermissionMode:         acperm.ModeBypass,
		MaxTurns:               1,
		MaxTokens:              8192,
		NonStreaming:           !c.Stream,
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("model returned no reply content (the request went through, but no text came back)")
	}
	assert.That(reply != "", "connection test reply must not be empty")
	return lat, reply, nil
}
