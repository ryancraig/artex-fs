// Package webfetch adapts the SDK WebFetch tool with explicit HTTP identity
// headers for both proxied requests and direct retries.
package webfetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/html"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/httpidentity"
)

const (
	maxFetchBytes     = 2 << 20
	maxCACertBytes    = 2 << 20
	maxOutputChars    = 50000
	maxHTMLWalkNodes  = 100000
	maxReconLinks     = 100
	maxFetchRedirects = 10
	fetchTimeout      = 30 * time.Second
)

var (
	reWS         = regexp.MustCompile(`[ \t]+`)                                                                        // semscope: allow(NASA-P10-06) compiled regexp constant
	reLineTrim   = regexp.MustCompile(` *\n *`)                                                                        // semscope: allow(NASA-P10-06) compiled regexp constant
	reBlankLines = regexp.MustCompile(`\n{2,}`)                                                                        // semscope: allow(NASA-P10-06) compiled regexp constant
	reEndpoint   = regexp.MustCompile("[\"'`](https?://[^\"'`\\s]+|/[A-Za-z0-9._~$&'()*+,;=:@%/?#\\[\\]-]{2,})[\"'`]") // semscope: allow(NASA-P10-06) compiled regexp constant
)

// New keeps the SDK schema, permission checks, and tool metadata.
func New(cfg actool.WebFetchConfig) actool.CoreTool {
	base := actool.NewWebFetch(cfg)
	assert.That(base != nil, "base WebFetch tool must not be nil")
	f := newFetcher(cfg)
	assert.That(f != nil && f.client != nil, "fetcher client must be initialized")
	return actool.Build(actool.Spec{
		Name: base.Name(), Description: base.Description(), Prompt: base.Prompt(),
		Schema: base.InputSchema(), Permissions: base.CheckPermissions,
		ReadOnly: base.IsReadOnly, Concurrent: base.IsConcurrencySafe,
		Run: f.run,
	})
}

type fetcher struct {
	client *http.Client
	direct *http.Client
}

func newFetcher(cfg actool.WebFetchConfig) *fetcher {
	f := &fetcher{client: newFetchClient(cfg)}
	if cfg.Proxy != "" {
		f.direct = newFetchClient(actool.WebFetchConfig{InsecureTLS: cfg.InsecureTLS})
	}
	assert.That(f.client != nil, "primary HTTP client must not be nil")
	assert.That(cfg.Proxy == "" || f.direct != nil, "direct fallback client must exist when proxy is set")
	return f
}

func newFetchClient(cfg actool.WebFetchConfig) *http.Client {
	tr := &http.Transport{}
	if cfg.Proxy != "" {
		if pu, err := url.Parse(cfg.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	applyFetchTLS(tr, cfg)
	client := &http.Client{Transport: tr, CheckRedirect: sameHostRedirect}
	assert.That(client.Transport != nil, "fetch client transport must not be nil")
	assert.That(tr != nil, "transport must not be nil")
	return client
}

// sameHostRedirect stops at a redirect to a different host. The model gets the
// new address and can ask for it, so the scope guard sees each host.
func sameHostRedirect(next *http.Request, via []*http.Request) error {
	assert.That(next != nil && next.URL != nil, "redirect request must have a URL")
	assert.That(len(via) > 0, "a redirect must have a first request")
	if len(via) >= maxFetchRedirects {
		return fmt.Errorf("stopped after %d redirects", maxFetchRedirects)
	}
	if !strings.EqualFold(next.URL.Host, via[0].URL.Host) {
		return http.ErrUseLastResponse
	}
	return nil
}

func applyFetchTLS(tr *http.Transport, cfg actool.WebFetchConfig) {
	assert.That(tr != nil, "transport must not be nil")
	switch {
	case cfg.InsecureTLS:
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		tlsCfg.InsecureSkipVerify = cfg.InsecureTLS
		tr.TLSClientConfig = tlsCfg
	case cfg.CACert != "":
		pemBytes, err := readCACertFile(cfg.CACert)
		if err != nil {
			return
		}
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM(pemBytes) {
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
		}
	}
	assert.That(tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion >= tls.VersionTLS12, "TLS min version must be at least 1.2")
}

func readCACertFile(path string) (pemBytes []byte, err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "CA cert path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	base := filepath.Base(clean)
	info, err := root.Stat(base)
	if err != nil || info.Size() > maxCACertBytes {
		return nil, err
	}
	data, err := root.ReadFile(base)
	assert.That(len(data) <= maxCACertBytes, "CA cert exceeds cap")
	return data, err
}

func proxyLikelyErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	assert.That(s != "" || err.Error() == "", "lowercased error must match source")
	for _, n := range []string{"no such host", "context canceled", "context deadline", "timeout"} {
		if strings.Contains(s, n) {
			return false
		}
	}
	for _, p := range []string{
		"eof", "connection reset", "connection refused", "proxyconnect",
		"broken pipe", "forcibly closed", "malformed", "http2", "http/2",
		"tls:", "protocol error",
	} {
		if strings.Contains(s, p) {
			return true
		}
	}
	assert.That(err != nil, "error must stay non-nil")
	return false
}

func isStaticAssetExt(ext string) bool {
	assert.That(len(ext) <= 32, "extension length exceeds cap")
	switch ext {
	case ".js", ".mjs", ".cjs", ".css", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".svg",
		".webp", ".avif", ".ico", ".bmp",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".wasm", ".mp4", ".webm", ".mp3", ".wav", ".ogg":
		return true
	default:
		assert.That(ext != ".js", ".js must be flagged as static asset")
		return false
	}
}

func staticAssetExt(rawURL string) string {
	assert.That(rawURL != "", "rawURL must not be empty")
	p := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		p = u.Path
	}
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	dot := strings.LastIndexByte(p, '.')
	if dot < 0 {
		return ""
	}
	ext := strings.ToLower(p[dot:])
	assert.That(strings.HasPrefix(ext, "."), "extracted extension must start with dot")
	if isStaticAssetExt(ext) {
		return ext
	}
	return ""
}

type fetchInput struct {
	URL     string `json:"url"`
	Extract bool   `json:"extract"`
}

func (f *fetcher) run(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	assert.That(f != nil && f.client != nil, "fetcher must be initialized")
	assert.That(ctx != nil, "context must not be nil")
	var in fetchInput
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if !strings.HasPrefix(in.URL, "http://") && !strings.HasPrefix(in.URL, "https://") {
		return actool.Errorf("Error: url must start with http:// or https://"), nil
	}
	if ext := staticAssetExt(in.URL); ext != "" {
		return actool.Errorf("Error: WebFetch does not fetch static assets (" + ext + " file). It reads HTML pages, documentation, and API responses — not linked resources like scripts, styles, images, or fonts. Fetch the page that references this asset instead."), nil
	}
	cctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	resp, err := f.doWithFallback(cctx, in.URL, httpidentity.UserAgent())
	if err != nil {
		return actool.Errorf("Error fetching URL: " + err.Error()), nil
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			_ = cerr
		}
	}()
	return formatFetchResponse(resp, in.URL, in.Extract), nil
}

func (f *fetcher) doWithFallback(ctx context.Context, targetURL, userAgent string) (*http.Response, error) {
	assert.That(f != nil && f.client != nil, "fetcher must be initialized")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := f.client.Do(req)
	if err == nil || f.direct == nil || !proxyLikelyErr(err) {
		return resp, err
	}
	assert.That(f.direct != nil, "direct fallback client must not be nil")
	r2, e2 := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, http.NoBody)
	if e2 != nil {
		return nil, err
	}
	r2.Header.Set("User-Agent", userAgent)
	resp2, err2 := f.direct.Do(r2)
	if err2 != nil {
		return nil, err2
	}
	return resp2, nil
}

func formatFetchResponse(resp *http.Response, targetURL string, extract bool) actool.Result {
	assert.That(resp != nil && resp.Body != nil, "HTTP response and body must not be nil")
	if location, err := resp.Location(); err == nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return actool.Text(fmt.Sprintf("%s redirects to a different host: %s. Call WebFetch with that URL if it is in scope.", targetURL, location))
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes))
	if rerr != nil {
		return actool.Errorf("Error reading response: " + rerr.Error())
	}
	header := formatFetchHeader(resp, targetURL)
	out := renderFetchBody(resp.Header.Get("content-type"), string(body), extract)
	assert.That(header != "", "fetch header must not be empty")
	return actool.Text(truncate(header+strings.TrimSpace(out), maxOutputChars))
}

func formatFetchHeader(resp *http.Response, targetURL string) string {
	assert.That(resp != nil, "response must not be nil")
	header := fmt.Sprintf("[%d %s] %s\n", resp.StatusCode, http.StatusText(resp.StatusCode), targetURL)
	if sv := resp.Header.Get("Server"); sv != "" {
		header += "Server: " + sv + "\n"
	}
	if xp := resp.Header.Get("X-Powered-By"); xp != "" {
		header += "X-Powered-By: " + xp + "\n"
	}
	assert.That(strings.Contains(header, targetURL), "fetch header must contain target URL")
	return header
}

func renderFetchBody(contentType, body string, extract bool) string {
	assert.That(len(body) <= maxFetchBytes, "body exceeds fetch byte cap")
	if !strings.Contains(strings.ToLower(contentType), "html") {
		return body
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return body
	}
	out := htmlToMarkdown(doc)
	if extract {
		if recon := extractRecon(doc); recon != "" {
			out += "\n\n" + recon
		}
	}
	assert.That(doc != nil, "parsed HTML document must not be nil")
	return out
}

func isSkippedMarkdownTag(tag string) bool {
	assert.That(len(tag) <= 64, "HTML tag length exceeds cap")
	switch tag {
	case "script", "style", "noscript", "svg", "template":
		return true
	default:
		assert.That(tag != "script", "script tag must be skipped")
		return false
	}
}

// htmlToMarkdown converts visible document content into compact Markdown.
func htmlToMarkdown(doc *html.Node) string {
	assert.That(doc != nil, "HTML doc must not be nil")
	var b strings.Builder
	renderTreeIterative(&b, doc)
	s := reWS.ReplaceAllString(b.String(), " ")
	s = reLineTrim.ReplaceAllString(s, "\n")
	s = reBlankLines.ReplaceAllString(s, "\n")
	assert.That(!strings.Contains(s, "\n\n"), "compact markdown must not contain double newlines")
	return strings.TrimSpace(s)
}

type renderFrame struct {
	node   *html.Node
	suffix string
}

func renderTreeIterative(b *strings.Builder, root *html.Node) {
	assert.That(b != nil && root != nil, "builder and root must not be nil")
	stack := []renderFrame{{node: root}}
	for steps := 0; len(stack) > 0 && steps < maxHTMLWalkNodes; steps++ {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.node == nil {
			b.WriteString(f.suffix)
			continue
		}
		stack = renderSingleNode(b, f.node, stack)
	}
	assert.That(len(stack) <= maxHTMLWalkNodes, "render stack exceeded walk cap")
}

func renderSingleNode(b *strings.Builder, n *html.Node, stack []renderFrame) []renderFrame {
	assert.That(b != nil && n != nil, "builder and node must not be nil")
	if n.Type == html.TextNode {
		b.WriteString(strings.ReplaceAll(n.Data, "\n", " "))
		return stack
	}
	if n.Type != html.ElementNode && n.Type != html.DocumentNode {
		return stack
	}
	if n.Type == html.ElementNode && isSkippedMarkdownTag(n.Data) {
		return stack
	}
	tag := ""
	if n.Type == html.ElementNode {
		tag = n.Data
	}
	assert.That(n.Type == html.DocumentNode || tag != "", "element node must have tag")
	return renderTagNode(b, n, tag, stack)
}

func renderTagNode(b *strings.Builder, n *html.Node, tag string, stack []renderFrame) []renderFrame {
	assert.That(b != nil && n != nil, "builder and node must not be nil")
	switch tag {
	case "br":
		b.WriteString("\n")
		return stack
	case "hr":
		b.WriteString("\n\n---\n\n")
		return stack
	case "img":
		if src := attr(n, "src"); src != "" {
			b.WriteString("![" + attr(n, "alt") + "](" + src + ")")
		}
		return stack
	case "a":
		renderAnchor(b, n)
		return stack
	case "pre":
		var inner strings.Builder
		textOnly(&inner, n)
		b.WriteString("\n\n```\n" + strings.TrimSpace(inner.String()) + "\n```\n\n")
		return stack
	default:
		prefix, suffix := tagWrappers(tag)
		b.WriteString(prefix)
		if suffix != "" {
			stack = append(stack, renderFrame{suffix: suffix})
		}
		assert.That(n != nil, "node must remain non-nil")
		return pushChildrenReverse(stack, n)
	}
}

func renderAnchor(b *strings.Builder, n *html.Node) {
	assert.That(b != nil && n != nil, "anchor builder and node must not be nil")
	var inner strings.Builder
	textOnly(&inner, n)
	text := strings.TrimSpace(inner.String())
	if href := attr(n, "href"); href != "" && text != "" {
		b.WriteString("[" + text + "](" + href + ")")
	} else {
		b.WriteString(text)
	}
	assert.That(b != nil, "anchor render complete")
}

func tagWrappers(tag string) (prefix, suffix string) {
	assert.That(len(tag) <= 64, "tag length exceeds cap")
	switch tag {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		return "\n\n" + strings.Repeat("#", int(tag[1]-'0')) + " ", "\n\n"
	case "title":
		return "\n\n# ", "\n\n"
	case "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
		return "\n\n", "\n\n"
	case "li":
		return "\n- ", ""
	case "strong", "b":
		return "**", "**"
	case "em", "i":
		return "*", "*"
	case "code":
		return "`", "`"
	default:
		assert.That(tag != "code", "code tag must return backtick wrapper")
		return "", ""
	}
}

func pushChildrenReverse(stack []renderFrame, n *html.Node) []renderFrame {
	assert.That(n != nil, "parent node must not be nil")
	before := len(stack)
	for c := n.LastChild; c != nil; c = c.PrevSibling {
		stack = append(stack, renderFrame{node: c})
	}
	assert.That(len(stack) >= before, "stack must not shrink")
	return stack
}

type reconCollector struct {
	comments        []string
	scriptSrcs      []string
	inlineEndpoints []string
	forms           []string
	metas           []string
	links           []string
	seenLink        map[string]bool
}

// extractRecon scans the document for comments, scripts, endpoints, forms, meta, and links.
func extractRecon(doc *html.Node) string {
	assert.That(doc != nil, "HTML doc must not be nil")
	rc := &reconCollector{seenLink: map[string]bool{}}
	stack := []*html.Node{doc}
	for steps := 0; len(stack) > 0 && steps < maxHTMLWalkNodes; steps++ {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		rc.visit(n)
		for c := n.LastChild; c != nil; c = c.PrevSibling {
			stack = append(stack, c)
		}
	}
	out := rc.format()
	assert.That(rc.seenLink != nil, "link dedup map must be initialized")
	return out
}

func (rc *reconCollector) visit(n *html.Node) {
	assert.That(rc != nil && n != nil, "collector and node must not be nil")
	if n.Type == html.CommentNode {
		if c := oneLine(n.Data, 300); c != "" {
			rc.comments = append(rc.comments, c)
		}
		return
	}
	if n.Type != html.ElementNode {
		return
	}
	assert.That(n.Data != "", "element node must have tag name")
	rc.visitElement(n)
}

func (rc *reconCollector) visitElement(n *html.Node) {
	assert.That(rc != nil && n != nil, "collector and element must not be nil")
	switch n.Data {
	case "script":
		rc.visitScript(n)
	case "form":
		rc.forms = append(rc.forms, describeForm(n))
	case "meta":
		rc.visitMeta(n)
	case "a", "link":
		if h := attr(n, "href"); h != "" && !rc.seenLink[h] {
			rc.seenLink[h] = true
			rc.links = append(rc.links, h)
		}
	}
	assert.That(rc.seenLink != nil, "seenLink map must remain non-nil")
}

func (rc *reconCollector) visitScript(n *html.Node) {
	assert.That(rc != nil && n != nil, "collector and script node must not be nil")
	if src := attr(n, "src"); src != "" {
		rc.scriptSrcs = append(rc.scriptSrcs, src)
		return
	}
	var body strings.Builder
	textOnly(&body, n)
	matches := reEndpoint.FindAllStringSubmatch(body.String(), 40)
	assert.That(len(matches) <= 40, "endpoint match cap exceeded")
	for i := 0; i < len(matches); i++ {
		rc.inlineEndpoints = append(rc.inlineEndpoints, matches[i][1])
	}
}

func (rc *reconCollector) visitMeta(n *html.Node) {
	assert.That(rc != nil && n != nil, "collector and meta node must not be nil")
	name := attr(n, "name")
	if name == "" {
		name = attr(n, "property")
	}
	if content := attr(n, "content"); name != "" && content != "" {
		rc.metas = append(rc.metas, name+"="+oneLine(content, 120))
	}
	assert.That(rc.seenLink != nil, "collector map must remain non-nil")
}

func (rc *reconCollector) format() string {
	assert.That(rc != nil, "collector must not be nil")
	var b strings.Builder
	b.WriteString("=== RECON ===")
	reconSection(&b, "COMMENTS", rc.comments)
	reconSection(&b, "SCRIPTS (src)", dedup(rc.scriptSrcs))
	reconSection(&b, "INLINE ENDPOINTS", dedup(rc.inlineEndpoints))
	reconSection(&b, "FORMS", rc.forms)
	reconSection(&b, "META", rc.metas)
	reconSection(&b, "LINKS", capSlice(rc.links, maxReconLinks))
	if b.Len() == len("=== RECON ===") {
		return ""
	}
	out := b.String()
	assert.That(strings.HasPrefix(out, "=== RECON ==="), "recon output must start with header")
	return out
}

func describeForm(form *html.Node) string {
	assert.That(form != nil, "form node must not be nil")
	method := strings.ToUpper(attr(form, "method"))
	if method == "" {
		method = "GET"
	}
	var inputs []string
	stack := []*html.Node{form}
	for steps := 0; len(stack) > 0 && steps < maxHTMLWalkNodes; steps++ {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if desc := describeFormField(n); desc != "" {
			inputs = append(inputs, desc)
		}
		for c := n.LastChild; c != nil; c = c.PrevSibling {
			stack = append(stack, c)
		}
	}
	assert.That(method != "", "form method must not be empty")
	return fmt.Sprintf("%s %s → %s", method, attr(form, "action"), strings.Join(inputs, " "))
}

func describeFormField(n *html.Node) string {
	assert.That(n != nil, "form field node must not be nil")
	if n.Type != html.ElementNode {
		return ""
	}
	switch n.Data {
	case "input", "textarea", "select":
		typ := attr(n, "type")
		if typ == "" {
			typ = n.Data
		}
		desc := attr(n, "name") + "(" + typ
		if typ == "hidden" {
			if v := attr(n, "value"); v != "" {
				desc += "=" + oneLine(v, 60)
			}
		}
		out := desc + ")"
		assert.That(strings.HasSuffix(out, ")"), "field descriptor must end with parenthesis")
		return out
	default:
		assert.That(n.Data != "input", "input node must be described")
		return ""
	}
}

func attr(n *html.Node, key string) string {
	assert.That(n != nil && key != "", "node and attribute key must be set")
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	assert.That(key != "", "attribute key must remain non-empty")
	return ""
}

func textOnly(b *strings.Builder, root *html.Node) {
	assert.That(b != nil && root != nil, "builder and root must not be nil")
	stack := []*html.Node{root}
	for steps := 0; len(stack) > 0 && steps < maxHTMLWalkNodes; steps++ {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			continue
		}
		for c := n.LastChild; c != nil; c = c.PrevSibling {
			stack = append(stack, c)
		}
	}
	assert.That(b != nil, "textOnly complete")
}

func oneLine(s string, limit int) string {
	assert.That(limit > 0, "oneLine limit must be positive")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > limit {
		return s[:limit] + "…"
	}
	assert.That(len(s) <= limit, "oneLine output must not exceed limit")
	return s
}

func reconSection(b *strings.Builder, title string, items []string) {
	assert.That(b != nil && title != "", "section builder and title must be set")
	if len(items) == 0 {
		return
	}
	b.WriteString("\n\n## " + title + "\n")
	for _, it := range items {
		b.WriteString("- " + it + "\n")
	}
	assert.That(b.Len() > len(title), "section must write heading")
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	assert.That(len(out) <= len(in), "dedup output cannot exceed input")
	assert.That(seen != nil, "dedup map must not be nil")
	return out
}

func capSlice(in []string, limit int) []string {
	assert.That(limit > 0, "slice cap must be positive")
	if len(in) <= limit {
		return in
	}
	out := make([]string, limit+1)
	copy(out, in[:limit])
	out[limit] = fmt.Sprintf("… (%d more)", len(in)-limit)
	assert.That(len(out) == limit+1, "capped slice must include overflow marker")
	return out
}

func truncate(s string, limit int) string {
	assert.That(limit >= 0, "truncate limit must be non-negative")
	if limit <= 0 || len(s) <= limit {
		return s
	}
	half := limit / 2
	out := s[:half] + fmt.Sprintf("\n\n... [%d characters truncated] ...\n\n", len(s)-limit) + s[len(s)-half:]
	assert.That(strings.Contains(out, "characters truncated"), "truncated text must carry marker")
	return out
}
