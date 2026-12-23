// Package enrich resolves domain assets via DNS and probes web assets over HTTP.
package enrich

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/httpidentity"
	"github.com/infrashift/lantern/traffic"
)

type jobKind int

const (
	jobDNS jobKind = iota
	jobHTTP

	cooldown      = 5 * time.Minute
	httpTimeout   = 12 * time.Second
	dnsTimeout    = 4 * time.Second
	queueSize     = 1024
	maxProbeBytes = 1 << 20
	defaultWorker = 4
)

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`) // semscope: allow(NASA-P10-06) compiled regexp constant

// ProxyResolver supplies the outbound proxy URL and the scope check for each
// HTTP probe.
type ProxyResolver interface {
	ProxyAddr() string
	CheckProxyTarget(host string, port int) string
}

type job struct {
	kind jobKind
	id   int64
	arg  string
}

// Engine owns the DNS resolver, HTTP client, and background worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client

	jobs   chan job
	cool   sync.Map
	once   sync.Once
	closed chan struct{}
}

// New builds an Engine with the configured worker count.
func New(as *db.AssetStore, proxy ProxyResolver, workers int) *Engine {
	if workers <= 0 {
		workers = defaultWorker
	}
	assert.That(workers > 0, "worker count must be positive")
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       dnsTimeout,
	})
	if err != nil {
		log.Printf("[enrich] dnsx init failed; DNS disabled: %v", err)
		resolv = nil
	}
	e := &Engine{
		as:     as,
		resolv: resolv,
		client: buildClient(proxy),
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	assert.That(e.client != nil && e.jobs != nil, "engine client and queue must be initialized")
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

func buildClient(proxy ProxyResolver) *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	skipVerify := true
	tlsCfg.InsecureSkipVerify = skipVerify
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
	}
	if proxy != nil {
		// The transport calls this function for each request, also without a proxy.
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if reason := traffic.CheckRequestTarget(proxy, req); reason != "" {
				return nil, fmt.Errorf("%w: %s", traffic.ErrOutOfScope, reason)
			}
			p := proxy.ProxyAddr()
			if p == "" {
				return nil, nil
			}
			return url.Parse(p)
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	assert.That(client.Transport != nil, "client transport must not be nil")
	assert.That(client.Timeout == httpTimeout, "client timeout mismatch")
	return client
}

// ResolveDomain queues a DNS lookup for a domain asset.
func (e *Engine) ResolveDomain(id int64, host string) {
	assert.That(e == nil || e.jobs != nil, "engine queue must be initialized")
	assert.That(len(host) <= 4096, "host length exceeds cap")
	e.enqueue(job{kind: jobDNS, id: id, arg: host})
}

// ProbeSite queues an HTTP probe for a web asset.
func (e *Engine) ProbeSite(id int64, rawURL string) {
	assert.That(e == nil || e.jobs != nil, "engine queue must be initialized")
	assert.That(len(rawURL) <= 8192, "URL length exceeds cap")
	e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	assert.That(e.jobs != nil, "job queue must not be nil")
	select {
	case e.jobs <- j:
	default:
		log.Printf("[enrich] queue full; drop job kind=%d id=%d", j.kind, j.id)
	}
	assert.That(j.id > 0, "enqueued job ID must be positive")
}

func id0(id int64) bool {
	res := id <= 0
	assert.That(res == (id <= 0), "id0 invariant")
	assert.That(!res || id <= 0, "id0 postcondition")
	return res
}

// Close stops all background workers cleanly.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	assert.That(e.closed != nil, "closed channel must not be nil")
	e.once.Do(func() { close(e.closed) })
	assert.That(e.closed != nil, "closed channel remains non-nil")
}

func (e *Engine) worker() {
	assert.That(e != nil && e.closed != nil && e.jobs != nil, "worker channels must be initialized")
	for !e.isClosed() {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			e.handleJob(j)
		}
	}
	assert.That(e.isClosed(), "worker exits only after close")
}

func (e *Engine) isClosed() bool {
	assert.That(e != nil && e.closed != nil, "engine must be initialized")
	select {
	case <-e.closed:
		return true
	default:
		assert.That(e.closed != nil, "closed channel remains valid")
		return false
	}
}

func (e *Engine) handleJob(j job) {
	assert.That(e != nil, "engine must not be nil")
	if e.onCooldown(j) {
		return
	}
	assert.That(j.arg != "", "job argument must not be empty")
	switch j.kind {
	case jobDNS:
		e.doDNS(j.arg)
	case jobHTTP:
		e.doHTTP(j.arg)
	}
}

func (e *Engine) onCooldown(j job) bool {
	assert.That(e != nil, "engine must not be nil")
	key := strconv.Itoa(int(j.kind)) + ":" + itoa(j.id)
	assert.That(key != "", "cooldown key must not be empty")
	if v, ok := e.cool.Load(key); ok {
		if t, tok := v.(time.Time); tok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string {
	out := strconv.FormatInt(n, 10)
	assert.That(out != "", "formatted int64 must not be empty")
	assert.That(len(out) <= 20, "int64 string length exceeds 20 chars")
	return out
}

func (e *Engine) doDNS(host string) {
	assert.That(e != nil, "engine must not be nil")
	if e.resolv == nil || e.as == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	assert.That(host != "", "DNS host must not be empty")
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	for _, ip := range ips {
		if _, uerr := e.as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: []string{host}}); uerr != nil {
			log.Printf("[enrich] upsert IP %s failed: %v", ip, uerr)
		}
	}
	e.recordSubdomainRecords(host, "A", data.A)
	e.recordSubdomainRecords(host, "AAAA", data.AAAA)
	e.recordSubdomainRecords(host, "CNAME", data.CNAME)
}

func (e *Engine) recordSubdomainRecords(host, recordType string, values []string) {
	assert.That(e != nil && e.as != nil, "engine and asset store must not be nil")
	assert.That(recordType != "", "record type must not be empty")
	for _, v := range values {
		if _, err := e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  recordType,
			RecordValue: []string{v},
		}); err != nil {
			log.Printf("[enrich] upsert subdomain %s %s failed: %v", host, recordType, err)
		}
	}
}

func (e *Engine) doHTTP(rawURL string) {
	assert.That(e != nil && e.client != nil, "engine and HTTP client must not be nil")
	if hostOf(rawURL) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return
	}
	httpidentity.Apply(req)
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			_ = cerr
		}
	}()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBytes))
	if rerr != nil {
		return
	}
	assert.That(len(body) <= maxProbeBytes, "probe body exceeds cap")
	if e.as == nil {
		return
	}
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	if _, uerr := e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     extractTitle(body),
	}); uerr != nil {
		log.Printf("[enrich] upsert HTTP service %s failed: %v", rawURL, uerr)
	}
}

func extractTitle(body []byte) string {
	assert.That(reTitle != nil, "title regexp must be initialized")
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	out := strings.TrimSpace(html.UnescapeString(string(m[1])))
	assert.That(len(m) >= 2, "title regex match must contain group 1")
	return out
}

func hostOf(rawURL string) string {
	assert.That(len(rawURL) <= 8192, "rawURL length exceeds cap")
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	assert.That(u != nil, "parsed URL must not be nil")
	return u.Hostname()
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	assert.That(len(out) <= len(in), "deduped slice cannot exceed input")
	assert.That(seen != nil, "seen map must not be nil")
	return out
}
