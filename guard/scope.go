package guard

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	envScopePolicyPath = "LANTERN_SCOPE_POLICY"
	maxScopeFileBytes  = 256 << 10
	maxScopeEntries    = 256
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
// An enforcer from CombineScopes has layers, and a target must pass each layer.
type ScopeEnforcer struct {
	layers       []*ScopeEnforcer
	combined     bool
	trusted      map[string]bool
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
	v, err := cueschema.Shared()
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
	for _, size := range []int{len(p.AllowedHosts), len(p.AllowedCIDRs), len(p.AllowedPorts), len(p.DeniedHosts), len(p.DeniedCIDRs)} {
		if size > maxScopeEntries {
			return nil, fmt.Errorf("a scope policy list has %d entries, and the maximum is %d", size, maxScopeEntries)
		}
	}
	allowedCIDRs, err := parsePrefixes(p.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	deniedCIDRs, err := parsePrefixes(p.DeniedCIDRs)
	if err != nil {
		return nil, err
	}
	e := &ScopeEnforcer{
		allowedHosts: hostSet(p.AllowedHosts),
		allowedPorts: make(map[int]bool, len(p.AllowedPorts)),
		deniedHosts:  hostSet(p.DeniedHosts),
		allowedCIDRs: allowedCIDRs,
		deniedCIDRs:  deniedCIDRs,
	}
	for _, port := range p.AllowedPorts {
		e.allowedPorts[port] = true
	}
	assert.That(e.deniedHosts != nil && e.allowedHosts != nil, "scope host maps must be initialized")
	assert.That(len(e.allowedPorts) <= maxScopeEntries, "scope port map must stay bounded")
	return e, nil
}

func hostSet(raw []string) map[string]bool {
	assert.That(len(raw) <= maxScopeEntries, "scope host list exceeds cap")
	out := make(map[string]bool, len(raw))
	for _, host := range raw {
		out[normalizeHost(host)] = true
	}
	assert.That(len(out) <= len(raw), "host set cannot grow")
	return out
}

func normalizeHost(host string) string {
	out := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	out = strings.TrimSuffix(out, ".")
	assert.That(len(out) <= len(host), "normalized host cannot grow")
	return out
}

// matchHost reports if set has host, or a "*." entry for a parent of host.
func matchHost(host string, set map[string]bool) bool {
	assert.That(host != "", "host must not be empty")
	if set[host] {
		return true
	}
	rest := host
	for range strings.Count(host, ".") {
		_, parent, found := strings.Cut(rest, ".")
		if !found {
			return false
		}
		if set["*."+parent] {
			return true
		}
		rest = parent
	}
	assert.That(!set[host], "an exact match must return early")
	return false
}

// CombineScopes returns an enforcer that applies each policy that is not nil.
// It refuses each target when no policy has an allowed host or CIDR. Trusted
// entries are Lantern services, in the form "host", "*.domain" or "host:port".
func CombineScopes(trusted []string, policies ...*ScopeEnforcer) *ScopeEnforcer {
	assert.That(len(policies) <= maxScopeEntries, "scope policy count exceeds cap")
	e := &ScopeEnforcer{combined: true, trusted: make(map[string]bool, len(trusted))}
	for _, policy := range policies {
		if policy != nil {
			e.layers = append(e.layers, policy)
		}
	}
	for _, entry := range trusted {
		if host := normalizeHost(entry); host != "" {
			e.trusted[host] = true
		}
	}
	assert.That(len(e.layers) <= len(policies), "layer count cannot grow")
	return e
}

// HasTargets reports if a policy names an allowed host or CIDR.
func (e *ScopeEnforcer) HasTargets() bool {
	if e == nil {
		return false
	}
	if !e.combined {
		return len(e.allowedHosts) > 0 || len(e.allowedCIDRs) > 0
	}
	for _, layer := range e.layers {
		assert.That(!layer.combined, "a scope layer must not have layers")
		if len(layer.allowedHosts) > 0 || len(layer.allowedCIDRs) > 0 {
			return true
		}
	}
	return false
}

func parsePrefixes(raw []string) ([]netip.Prefix, error) {
	assert.That(len(raw) <= maxScopeEntries, "CIDR input exceeds cap")
	out := make([]netip.Prefix, 0, len(raw))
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
	h := normalizeHost(host)
	if h == "" {
		return ""
	}
	if port < 0 || port > 65535 {
		return fmt.Sprintf("port %d is not valid", port)
	}
	if !e.combined {
		return e.checkLayer(h, port)
	}
	if matchHost(h, e.trusted) || e.trusted[h+":"+strconv.Itoa(port)] {
		return ""
	}
	if !e.HasTargets() {
		return "no scope policy names an allowed host or CIDR, so each target is refused"
	}
	for _, layer := range e.layers {
		assert.That(layer != nil, "scope layer must not be nil")
		if reason := layer.checkLayer(h, port); reason != "" {
			return reason
		}
	}
	return ""
}

func (e *ScopeEnforcer) checkLayer(h string, port int) string {
	assert.That(e != nil && !e.combined, "checkLayer needs a single policy")
	assert.That(h != "", "normalized host must not be empty")
	if matchHost(h, e.deniedHosts) {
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
	if matchHost(h, e.allowedHosts) || (isIP && matchPrefix(addr, e.allowedCIDRs)) {
		return ""
	}
	return fmt.Sprintf("target host %q is outside allowed scope policy", h)
}

// CheckResolvedIP returns a denial reason when a DNS answer is in a denied CIDR.
func (e *ScopeEnforcer) CheckResolvedIP(addr netip.Addr) string {
	if e == nil || !addr.IsValid() {
		return ""
	}
	layers := e.layers
	if !e.combined {
		layers = []*ScopeEnforcer{e}
	}
	assert.That(len(layers) <= maxScopeEntries, "scope layer count exceeds cap")
	for _, layer := range layers {
		if matchPrefix(addr.Unmap(), layer.deniedCIDRs) {
			return fmt.Sprintf("IP %s is inside a denied CIDR range", addr)
		}
	}
	return ""
}

// checkPrefix returns a denial reason unless each address of prefix is in scope.
func (e *ScopeEnforcer) checkPrefix(prefix netip.Prefix) string {
	assert.That(e != nil, "scope enforcer must not be nil")
	assert.That(prefix.IsValid(), "prefix must be valid")
	if prefix.IsSingleIP() {
		return e.CheckTarget(prefix.Addr().String(), 0)
	}
	if !e.HasTargets() {
		return "no scope policy names an allowed host or CIDR, so each target is refused"
	}
	layers := e.layers
	if !e.combined {
		layers = []*ScopeEnforcer{e}
	}
	for _, layer := range layers {
		for _, denied := range layer.deniedCIDRs {
			if denied.Overlaps(prefix) {
				return fmt.Sprintf("range %s overlaps the denied range %s", prefix, denied)
			}
		}
		if len(layer.allowedHosts) == 0 && len(layer.allowedCIDRs) == 0 {
			continue
		}
		if !containsPrefix(layer.allowedCIDRs, prefix) {
			return fmt.Sprintf("range %s is outside allowed scope policy", prefix)
		}
	}
	return ""
}

func containsPrefix(allowed []netip.Prefix, prefix netip.Prefix) bool {
	assert.That(prefix.IsValid(), "prefix must be valid")
	assert.That(len(allowed) <= maxScopeEntries, "prefix count exceeds cap")
	for _, candidate := range allowed {
		if candidate.Bits() <= prefix.Bits() && candidate.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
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
