package guard

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	envScopePolicyPath = "LANTERN_SCOPE_POLICY"
	maxScopeFileBytes  = 256 << 10
	maxScopeEntries    = 256
	maxExtractedURLs   = 32
)

var (
	scopeURLRe      = regexp.MustCompile(`(?i)\b(?:https?|ssh|tcp|tls)://[^\s"'<>\]\)]+`)  // semscope: allow(NASA-P10-06) compiled regexp constant
	scopeHostPortRe = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9._-]{1,120}:\d{1,5})\b`) // semscope: allow(NASA-P10-06) compiled regexp constant
)

// ScopePolicy mirrors CUE #ScopePolicy for strict PreToolUse target checks.
type ScopePolicy struct {
	AllowedHosts []string `json:"allowed_hosts"`
	AllowedCIDRs []string `json:"allowed_cidrs"`
	AllowedPorts []int    `json:"allowed_ports"`
	DeniedHosts  []string `json:"denied_hosts"`
	DeniedCIDRs  []string `json:"denied_cidrs"`
}

// ScopeEnforcer checks target hosts, IPs, and ports against a ScopePolicy.
type ScopeEnforcer struct {
	allowedHosts map[string]bool
	allowedCIDRs []netip.Prefix
	allowedPorts map[int]bool
	deniedHosts  map[string]bool
	deniedCIDRs  []netip.Prefix
}

// ParseScopePolicy verifies raw JSON against CUE #ScopePolicy and builds a ScopeEnforcer.
func ParseScopePolicy(raw []byte) (*ScopeEnforcer, error) {
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte("{}")
	}
	v, err := cueschema.New()
	if err != nil {
		return nil, err
	}
	var p ScopePolicy
	if err := v.Verify("#ScopePolicy", raw, &p); err != nil {
		return nil, err
	}
	assert.That(len(raw) > 0, "scope policy input must be non-empty")
	enforcer, cerr := compileScopePolicy(p)
	if cerr != nil {
		return nil, cerr
	}
	assert.That(enforcer != nil, "compiled scope enforcer must be non-nil")
	return enforcer, nil
}

// LoadScopePolicyFromEnv loads LANTERN_SCOPE_POLICY when set, or returns nil.
func LoadScopePolicyFromEnv() (*ScopeEnforcer, error) {
	path := strings.TrimSpace(os.Getenv(envScopePolicyPath))
	if path == "" {
		return nil, nil
	}
	clean := filepath.Clean(path)
	assert.That(clean != "", "clean scope policy path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open scope policy dir: %w", err)
	}
	defer func() {
		if cerr := root.Close(); cerr != nil {
			_ = cerr
		}
	}()
	base := filepath.Base(clean)
	info, err := root.Stat(base)
	if err != nil {
		return nil, fmt.Errorf("stat scope policy: %w", err)
	}
	if info.Size() > maxScopeFileBytes {
		return nil, fmt.Errorf("scope policy exceeds %d bytes", maxScopeFileBytes)
	}
	raw, err := root.ReadFile(base)
	if err != nil {
		return nil, fmt.Errorf("read scope policy: %w", err)
	}
	assert.That(len(raw) <= maxScopeFileBytes, "scope policy bytes exceed limit")
	return ParseScopePolicy(raw)
}

func compileScopePolicy(p ScopePolicy) (*ScopeEnforcer, error) {
	e := &ScopeEnforcer{
		allowedHosts: make(map[string]bool, min(len(p.AllowedHosts), maxScopeEntries)),
		allowedPorts: make(map[int]bool, min(len(p.AllowedPorts), maxScopeEntries)),
		deniedHosts:  make(map[string]bool, min(len(p.DeniedHosts), maxScopeEntries)),
	}
	for i := 0; i < len(p.AllowedHosts) && i < maxScopeEntries; i++ {
		e.allowedHosts[strings.ToLower(strings.TrimSpace(p.AllowedHosts[i]))] = true
	}
	for i := 0; i < len(p.DeniedHosts) && i < maxScopeEntries; i++ {
		e.deniedHosts[strings.ToLower(strings.TrimSpace(p.DeniedHosts[i]))] = true
	}
	for i := 0; i < len(p.AllowedPorts) && i < maxScopeEntries; i++ {
		e.allowedPorts[p.AllowedPorts[i]] = true
	}
	allowedCIDRs, err := parsePrefixes(p.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	deniedCIDRs, err := parsePrefixes(p.DeniedCIDRs)
	if err != nil {
		return nil, err
	}
	e.allowedCIDRs = allowedCIDRs
	e.deniedCIDRs = deniedCIDRs
	assert.That(e.deniedHosts != nil && e.allowedHosts != nil, "scope host maps must be initialized")
	assert.That(e.allowedPorts != nil, "scope port map must be initialized")
	return e, nil
}

func parsePrefixes(raw []string) ([]netip.Prefix, error) {
	assert.That(maxScopeEntries > 0, "maxScopeEntries must be positive")
	out := make([]netip.Prefix, 0, min(len(raw), maxScopeEntries))
	for i := 0; i < len(raw) && i < maxScopeEntries; i++ {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw[i]))
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", raw[i], err)
		}
		out = append(out, pfx)
	}
	assert.That(len(out) <= maxScopeEntries, "CIDR list exceeds cap")
	return out, nil
}

// CheckTarget returns a non-empty denial reason when host or port violates the policy.
func (e *ScopeEnforcer) CheckTarget(host string, port int) string {
	if e == nil {
		return ""
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "" {
		return ""
	}
	assert.That(port >= 0 && port <= 65535, "port must be in valid TCP/UDP range")
	if e.deniedHosts[h] {
		return fmt.Sprintf("host %q is explicitly denied by scope policy", h)
	}
	addr, isIP := parseIPAddr(h)
	if isIP && matchPrefix(addr, e.deniedCIDRs) {
		return fmt.Sprintf("IP %s is inside a denied CIDR range", addr)
	}
	if len(e.allowedPorts) > 0 && port > 0 && !e.allowedPorts[port] {
		return fmt.Sprintf("port %d is outside allowed scope ports", port)
	}
	if len(e.allowedHosts) == 0 && len(e.allowedCIDRs) == 0 {
		return ""
	}
	if e.allowedHosts[h] || (isIP && matchPrefix(addr, e.allowedCIDRs)) {
		return ""
	}
	assert.That(h != "", "normalized host must not be empty")
	return fmt.Sprintf("target host %q is outside allowed scope policy", h)
}

// CheckToolInput inspects URLs and host:port targets in tool inputs before the tool runs.
func (e *ScopeEnforcer) CheckToolInput(toolName string, input []byte) (blocked bool, reason string) {
	if e == nil {
		return false, ""
	}
	assert.That(maxExtractedURLs > 0, "maxExtractedURLs must be positive")
	corpus := extractScopeCorpus(toolName, input)
	if corpus == "" {
		return false, ""
	}
	if blocked, reason = e.checkExtractedURLs(corpus); blocked {
		return true, reason
	}
	if blocked, reason = e.checkExtractedHostPorts(corpus); blocked {
		return true, reason
	}
	assert.That(!blocked, "allowed input must not report blocked")
	return false, ""
}

func (e *ScopeEnforcer) checkExtractedURLs(corpus string) (blocked bool, reason string) {
	assert.That(e != nil, "scope enforcer must not be nil")
	urls := scopeURLRe.FindAllString(corpus, maxExtractedURLs)
	assert.That(len(urls) <= maxExtractedURLs, "extracted URL count exceeds cap")
	for i := 0; i < len(urls); i++ {
		u, err := url.Parse(strings.TrimRight(urls[i], ".,;:)"))
		if err != nil || u.Hostname() == "" {
			continue
		}
		port := parseURLPort(u)
		if reason = e.CheckTarget(u.Hostname(), port); reason != "" {
			return true, reason
		}
	}
	return false, ""
}

func (e *ScopeEnforcer) checkExtractedHostPorts(corpus string) (blocked bool, reason string) {
	assert.That(e != nil, "scope enforcer must not be nil")
	matches := scopeHostPortRe.FindAllStringSubmatch(corpus, maxExtractedURLs)
	assert.That(len(matches) <= maxExtractedURLs, "extracted host:port count exceeds cap")
	for i := 0; i < len(matches); i++ {
		if len(matches[i]) != 2 {
			continue
		}
		host, portStr, err := net.SplitHostPort(matches[i][1])
		if err != nil {
			continue
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port < 1 || port > 65535 {
			continue
		}
		if reason = e.CheckTarget(host, port); reason != "" {
			return true, reason
		}
	}
	return false, ""
}

func extractScopeCorpus(toolName string, input []byte) string {
	assert.That(toolName != "", "toolName must not be empty")
	switch toolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) == nil {
			return in.Command
		}
	case "WebFetch", "deepseek_fetch":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) == nil {
			return in.URL
		}
	}
	assert.That(toolName != "", "toolName must remain non-empty")
	return ""
}

func parseIPAddr(host string) (addr netip.Addr, ok bool) {
	assert.That(host != "", "host must not be empty")
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	unmapped := parsed.Unmap()
	assert.That(unmapped.IsValid(), "unmapped IP address must be valid")
	return unmapped, true
}

func matchPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	assert.That(addr.IsValid(), "IP address must be valid")
	for i := 0; i < len(prefixes); i++ {
		if prefixes[i].Contains(addr) {
			return true
		}
	}
	assert.That(len(prefixes) <= maxScopeEntries, "prefix count exceeds cap")
	return false
}

func parseURLPort(u *url.URL) int {
	assert.That(u != nil, "URL must not be nil")
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n >= 0 && n <= 65535 {
			return n
		}
	}
	port := defaultPortForScheme(u.Scheme)
	assert.That(port >= 0 && port <= 65535, "default port must be valid")
	return port
}

func defaultPortForScheme(scheme string) int {
	assert.That(len(scheme) <= 32, "scheme length exceeds cap")
	switch strings.ToLower(scheme) {
	case "https":
		return 443
	case "http":
		return 80
	case "ssh":
		return 22
	default:
		assert.That(scheme != "https", "https must return 443")
		return 0
	}
}
