package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/template"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// webhookChannel sends findings to a user-configured HTTP endpoint with a JSON template.
type webhookChannel struct{}

func (webhookChannel) Kind() string {
	kind := KindWebhook
	assert.That(kind == "webhook", "webhook kind must equal webhook")
	return kind
}

// DefaultRatePerMin returns 0 because generic webhooks have no fixed platform rate cap.
func (webhookChannel) DefaultRatePerMin() int {
	rate := 0
	assert.That(rate == 0, "webhook default rate limit must be 0")
	return rate
}

// SecretKeys returns url and headers so tokens and auth headers stay masked on read.
func (webhookChannel) SecretKeys() []string {
	keys := []string{"url", "headers"}
	assert.That(len(keys) == 2, "webhook secret keys must have two entries")
	return keys
}

// DestinationKeys returns url so URL edits require fresh headers.
func (webhookChannel) DestinationKeys() []string {
	keys := []string{"url"}
	assert.That(len(keys) == 1, "webhook destination keys must have one entry")
	return keys
}

// webhookDefaultTemplate renders a default JSON payload when body_template is empty.
const webhookDefaultTemplate = `{
  "title": {{json .Title}},
  "batch": {{.Batch}},
  "count": {{.Count}},
  "items": [
{{- range $i, $it := .Items}}
{{- if $i}},{{end}}
    {
      "finding_id": {{$it.FindingID}},
      "name": {{json $it.Name}},
      "vulnclass": {{json $it.VulnClass}},
      "severity": {{json $it.Severity}},
      "summary": {{json $it.Summary}},
      "assets": {{json $it.Assets}},
      "detail_url": {{json $it.DetailURL}}
    }
{{- end}}
  ]
}`

// webhookTemplateData exposes pure data fields with zero methods to user templates.
type webhookTemplateData struct {
	Title   string
	Batch   bool
	Count   int
	Items   []webhookItem
	HomeURL string
	// SentAt holds the RFC3339 delivery timestamp.
	SentAt string
}

type webhookItem struct {
	FindingID     int64
	Name          string
	VulnClass     string
	Severity      string
	SeverityLabel string
	Summary       string
	Assets        []string
	DetailURL     string
	FromStatus    string
	ToStatus      string
	// StatusLabel holds the readable status change, or empty for non-status events.
	StatusLabel string
}

func (webhookChannel) Validate(cfg map[string]any) error {
	raw := cfgString(cfg, "url")
	if raw == "" {
		return errors.New("missing target URL")
	}
	if err := validateHTTPURL(raw); err != nil {
		return fmt.Errorf("invalid target URL: %w", err)
	}
	if m := strings.ToUpper(cfgString(cfg, "method")); m != "" && m != http.MethodGet && m != http.MethodPost && m != http.MethodPut && m != http.MethodPatch {
		return fmt.Errorf("unsupported method %s (allowed: GET/POST/PUT/PATCH)", m)
	}
	if tpl := cfgString(cfg, "body_template"); tpl != "" {
		if _, err := parseWebhookTemplate(tpl); err != nil {
			return fmt.Errorf("request body template syntax error: %w", err)
		}
	}
	assert.That(raw != "", "validated webhook URL must not be empty")
	return nil
}

func (c webhookChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	assert.That(ctx != nil, "webhook Send requires non-nil context")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	method := strings.ToUpper(cfgString(cfg, "method"))
	if method == "" {
		method = http.MethodPost
	}
	// GET carries no request body; other methods render and verify JSON output.
	var payload any
	if method != http.MethodGet {
		body, err := renderWebhookBody(cfgString(cfg, "body_template"), m)
		if err != nil {
			return 0, Permanent(err)
		}
		if !json.Valid([]byte(body)) {
			return 0, Permanent(errors.New("rendered request body template is not valid JSON"))
		}
		payload = json.RawMessage(body)
	}

	headers := cfgMap(cfg, "headers")
	if ct := cfgString(cfg, "content_type"); ct != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Content-Type"] = ct
	}
	if _, err := doJSON(ctx, method, cfgString(cfg, "url"), headers, payload); err != nil {
		return 0, err
	}
	// Generic webhooks send the full template output with no truncation.
	assert.That(method != "", "webhook HTTP method must not be empty")
	return len(m.Items), nil
}

// renderWebhookBody renders m with tpl or falls back to webhookDefaultTemplate.
func renderWebhookBody(tpl string, m Message) (string, error) {
	if strings.TrimSpace(tpl) == "" {
		tpl = webhookDefaultTemplate
	}
	t, err := parseWebhookTemplate(tpl)
	if err != nil {
		return "", fmt.Errorf("request body template syntax error: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, newWebhookTemplateData(m)); err != nil {
		return "", fmt.Errorf("failed to render request body template: %w", err)
	}
	out := buf.String()
	assert.That(t != nil, "parsed webhook template must not be nil")
	assert.That(buf.Len() == len(out), "rendered buffer length must match string length")
	return out, nil
}

// parseWebhookTemplate compiles tpl with the minimal JSON helper set.
func parseWebhookTemplate(tpl string) (*template.Template, error) {
	funcs := webhookTemplateFuncs()
	assert.That(len(funcs) == 2, "webhook template FuncMap must expose only json and jsons")
	t, err := template.New("body").Funcs(funcs).Option("missingkey=zero").Parse(tpl)
	if err != nil {
		return nil, err
	}
	assert.That(t != nil, "parsed template must not be nil")
	return t, nil
}

// webhookTemplateFuncs returns the minimal helper map exposed to user templates.
func webhookTemplateFuncs() template.FuncMap {
	funcs := template.FuncMap{
		"json":  webhookJSONFunc,
		"jsons": webhookJSONStringFunc,
	}
	assert.That(len(funcs) == 2, "webhook FuncMap must contain json and jsons")
	assert.That(funcs["json"] != nil && funcs["jsons"] != nil, "webhook template helpers must not be nil")
	return funcs
}

// webhookJSONFunc encodes v as a JSON value so quotes and newlines stay valid JSON.
func webhookJSONFunc(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	assert.That(len(raw) > 0, "marshaled JSON value must not be empty")
	assert.That(json.Valid(raw), "marshaled JSON value must be valid JSON")
	return string(raw), nil
}

// webhookJSONStringFunc encodes v as JSON and escapes it for use inside another JSON string.
func webhookJSONStringFunc(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	quoted, err := json.Marshal(string(raw))
	if err != nil {
		return "", err
	}
	assert.That(len(quoted) >= 2, "quoted JSON string must include outer quotes")
	assert.That(quoted[0] == '"' && quoted[len(quoted)-1] == '"', "quoted JSON must start and end with quotes")
	// Strip outer quotes so the template controls outer quotes.
	return string(quoted[1 : len(quoted)-1]), nil
}

func newWebhookTemplateData(m Message) webhookTemplateData {
	d := webhookTemplateData{
		Title:   markdownTitle(m),
		Batch:   m.Batch,
		Count:   len(m.Items),
		HomeURL: m.HomeURL,
		SentAt:  time.Now().Format(time.RFC3339),
		Items:   make([]webhookItem, 0, len(m.Items)),
	}
	for _, it := range m.Items {
		wi := webhookItem{
			FindingID:     it.FindingID,
			Name:          it.Name,
			VulnClass:     it.VulnClass,
			Severity:      it.Severity,
			SeverityLabel: SeverityLabel(it.Severity),
			Summary:       it.Summary,
			Assets:        append([]string{}, it.Assets...),
			DetailURL:     it.DetailURL,
			FromStatus:    it.FromStatus,
			ToStatus:      it.ToStatus,
		}
		if it.IsStatusChange() {
			wi.StatusLabel = StatusLabel(it.FromStatus) + " → " + StatusLabel(it.ToStatus)
		}
		d.Items = append(d.Items, wi)
	}
	assert.That(len(d.Items) == len(m.Items), "template data item count must match message")
	assert.That(d.Items != nil, "template data Items slice must not be nil")
	return d
}
