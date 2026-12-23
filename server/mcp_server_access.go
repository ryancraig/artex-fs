package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Source allowlist checks restrict which callers can reach /mcp before token
// checks run. The server uses the TCP peer address unless that peer matches a
// trusted proxy entry, in which case it walks X-Forwarded-For from the right.

// maxMCPAccessEntries limits each list size per request.
const maxMCPAccessEntries = 200

// mcpAccessConfig holds JSON stored under db.SettingMCPServerAccess.
type mcpAccessConfig struct {
	AllowedIPs     []string `json:"allowed_ips"`
	TrustedProxies []string `json:"trusted_proxies"`
}

// mcpAccess holds parsed prefixes for per-request checks.
type mcpAccess struct {
	allowed []netip.Prefix
	proxies []netip.Prefix
}

// parseMCPAccessEntry parses one IP or CIDR entry into a canonical prefix.
func parseMCPAccessEntry(entry string) (netip.Prefix, error) {
	assert.That(entry != "", "access entry must not be empty")
	if strings.Contains(entry, "/") {
		return parseMCPAccessCIDR(entry)
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid IP or CIDR", entry)
	}
	addr = addr.Unmap().WithZone("")
	prefix := netip.PrefixFrom(addr, addr.BitLen())
	if !prefix.IsValid() {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid IP or CIDR", entry)
	}
	assert.That(prefix.IsValid(), "parsed prefix must be valid")
	return prefix, nil
}

// parseMCPAccessCIDR parses one CIDR entry and maps an IPv4-in-IPv6 prefix to IPv4.
func parseMCPAccessCIDR(entry string) (netip.Prefix, error) {
	assert.That(strings.Contains(entry, "/"), "CIDR entry must contain a slash")
	parsed, err := netip.ParsePrefix(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid IP or CIDR", entry)
	}
	bits := parsed.Bits()
	if parsed.Addr().Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, fmt.Errorf("%q is not a valid IP or CIDR", entry)
		}
		bits -= 96
	}
	prefix := netip.PrefixFrom(parsed.Addr().Unmap(), bits).Masked()
	if !prefix.IsValid() {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid IP or CIDR", entry)
	}
	assert.That(prefix.IsValid(), "parsed CIDR prefix must be valid")
	return prefix, nil
}

// parseMCPAccessList checks IP and CIDR entries and returns unique canonical
// strings and prefixes in input order.
func parseMCPAccessList(entries []string) ([]string, []netip.Prefix, error) {
	out := make([]string, 0, len(entries))
	prefixes := make([]netip.Prefix, 0, len(entries))
	seen := map[netip.Prefix]bool{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		prefix, err := parseMCPAccessEntry(entry)
		if err != nil {
			return nil, nil, err
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
		if prefix.IsSingleIP() {
			out = append(out, prefix.Addr().String())
		} else {
			out = append(out, prefix.String())
		}
	}
	if len(out) > maxMCPAccessEntries {
		return nil, nil, fmt.Errorf("at most %d entries", maxMCPAccessEntries)
	}
	assert.That(len(out) == len(prefixes), "string and prefix counts must match")
	return out, prefixes, nil
}

// normalizeMCPAccessConfig checks a config and returns its canonical form.
func normalizeMCPAccessConfig(cfg mcpAccessConfig) (mcpAccessConfig, mcpAccess, error) {
	allowed, allowedPrefixes, err := parseMCPAccessList(cfg.AllowedIPs)
	if err != nil {
		return cfg, mcpAccess{}, fmt.Errorf("source allowlist: %w", err)
	}
	proxies, proxyPrefixes, err := parseMCPAccessList(cfg.TrustedProxies)
	if err != nil {
		return cfg, mcpAccess{}, fmt.Errorf("trusted proxies: %w", err)
	}
	assert.That(len(allowed) == len(allowedPrefixes) && len(proxies) == len(proxyPrefixes), "normalized lists must match")
	return mcpAccessConfig{AllowedIPs: allowed, TrustedProxies: proxies},
		mcpAccess{allowed: allowedPrefixes, proxies: proxyPrefixes}, nil
}

// loadMCPAccess reads the saved access config and returns an error on corrupt data.
func loadMCPAccess(store interface {
	GetSetting(string) (string, bool, error)
}) (mcpAccessConfig, mcpAccess, error) {
	assert.That(store != nil, "settings store must not be nil")
	raw, ok, err := store.GetSetting(db.SettingMCPServerAccess)
	if err != nil {
		return mcpAccessConfig{}, mcpAccess{}, err
	}
	var cfg mcpAccessConfig
	if ok && strings.TrimSpace(raw) != "" {
		if unmarshalErr := json.Unmarshal([]byte(raw), &cfg); unmarshalErr != nil {
			return mcpAccessConfig{}, mcpAccess{}, fmt.Errorf("invalid MCP access configuration")
		}
	}
	return normalizeMCPAccessConfig(cfg)
}

func mcpPrefixesContain(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseMCPAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

// clientAddr resolves the source IP from RemoteAddr and trusted proxy hops.
func (a mcpAccess) clientAddr(r *http.Request) (netip.Addr, bool) {
	assert.That(r != nil, "request must not be nil")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	client, ok := parseMCPAddr(host)
	if !ok {
		return netip.Addr{}, false
	}
	if !mcpPrefixesContain(a.proxies, client) {
		return client, true
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, hopOK := parseMCPAddr(hops[i])
		if !hopOK {
			break
		}
		client = hop
		if !mcpPrefixesContain(a.proxies, hop) {
			break
		}
	}
	assert.That(client.IsValid(), "resolved client address must be valid")
	return client, true
}

// permits reports if the source IP can call /mcp.
func (a mcpAccess) permits(addr netip.Addr, known bool) bool {
	if len(a.allowed) == 0 {
		return true
	}
	return known && mcpPrefixesContain(a.allowed, addr)
}
