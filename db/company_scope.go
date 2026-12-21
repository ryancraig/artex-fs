package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/infrashift/lantern/internal/assert"
)

// ParsedScope holds one parsed company scope rule.
type ParsedScope struct {
	Kind   string
	Domain string
	Net    string
	Value  string
	Raw    string
}

// ScopeInput holds one typed or untyped company scope entry.
type ScopeInput struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
}

// NormalizeICP strips Unicode whitespace and lowercases an ICP value.
func NormalizeICP(value string) string {
	out := strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(value)))
	assert.That(len(out) <= len(value), "normalized ICP cannot exceed input bytes")
	return out
}

func normalizeKeyword(value string) string {
	out := strings.ToLower(strings.Join(strings.Fields(value), " "))
	assert.That(len(out) <= len(value), "normalized keyword cannot exceed input bytes")
	return out
}

func looksLikeIPv6(value string) bool {
	parts := strings.Split(value, ":")
	validSegments := 0
	for _, part := range parts {
		if part == "" {
			if validSegments > 0 || strings.HasPrefix(value, "::") {
				return true
			}
			continue
		}
		if len(part) > 4 || !isAllHexChars(part) {
			return false
		}
		validSegments++
		if validSegments >= 2 {
			return true
		}
	}
	return false
}

func isAllHexChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isASCIIHexByte(s[i]) {
			return false
		}
	}
	assert.That(s == "" || isASCIIHexByte(s[0]), "non-empty hex string starts with hex byte")
	return true
}

func looksLikeIPAddress(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.Count(value, ":") >= 2 {
		return looksLikeIPv6(value)
	}
	if !strings.Contains(value, ".") {
		return false
	}
	for _, r := range value {
		if r != '.' && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func parseICPScope(raw string) (ParsedScope, error) {
	value := NormalizeICP(raw)
	if value == "" {
		return ParsedScope{Kind: "icp", Raw: raw}, fmt.Errorf("ICP must not be empty")
	}
	out := ParsedScope{Kind: "icp", Value: value, Raw: raw}
	assert.That(out.Kind == "icp", "precondition failed: out.Kind == 'icp'")
	assert.That(out.Value != "", "precondition failed: out.Value != ''")
	return out, nil
}

func parseKeywordScope(raw string) (ParsedScope, error) {
	value := normalizeKeyword(raw)
	if value == "" {
		return ParsedScope{Kind: "keyword", Raw: raw}, fmt.Errorf("company keyword must not be empty")
	}
	out := ParsedScope{Kind: "keyword", Value: value, Raw: raw}
	assert.That(out.Kind == "keyword", "precondition failed: out.Kind == 'keyword'")
	assert.That(out.Value != "", "precondition failed: out.Value != ''")
	return out, nil
}

// ParseScopeInput validates one typed scope rule or auto-classifies an untyped rule.
func ParseScopeInput(input ScopeInput) (ParsedScope, error) {
	kind := strings.ToLower(strings.TrimSpace(input.Kind))
	raw := strings.TrimSpace(input.Value)
	if kind == "" {
		return ParseAutoScopeLine(raw)
	}
	switch kind {
	case "domain", "ip", "cidr":
		rule, err := ParseScopeLine(raw)
		if err != nil {
			return rule, err
		}
		if rule.Kind != kind {
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("%q is not a valid %s scope", raw, kind)
		}
		return rule, nil
	case "icp":
		return parseICPScope(raw)
	case "keyword":
		return parseKeywordScope(raw)
	default:
		assert.That(kind != "domain", "precondition failed: kind != 'domain'")
		assert.That(kind != "ip", "precondition failed: kind != 'ip'")
		assert.That(kind != "cidr", "precondition failed: kind != 'cidr'")
		return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("unsupported scope type: %s", kind)
	}
}

// ParseAutoScopeLine classifies one untyped scope line into CIDR, IP, domain, ICP, or keyword.
func ParseAutoScopeLine(line string) (ParsedScope, error) {
	raw := strings.TrimSpace(line)
	if raw == "" {
		return ParsedScope{}, fmt.Errorf("empty line")
	}
	if _, _, err := net.ParseCIDR(raw); err == nil {
		return ParseScopeLine(raw)
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ParseScopeLine(raw)
	}
	if slash := strings.LastIndexByte(raw, '/'); slash > 0 {
		address := strings.TrimSpace(raw[:slash])
		if net.ParseIP(address) != nil || looksLikeIPAddress(address) {
			return ParsedScope{Raw: raw}, fmt.Errorf("invalid CIDR: %s", raw)
		}
	}
	if looksLikeIPAddress(raw) {
		return ParsedScope{Raw: raw}, fmt.Errorf("invalid IP: %s", raw)
	}
	looksLikeDomain := strings.Contains(raw, "://") ||
		(strings.Contains(raw, ".") && strings.IndexFunc(raw, unicode.IsSpace) < 0)
	if looksLikeDomain {
		return ParseScopeLine(raw)
	}
	lower := strings.ToLower(raw)
	if !strings.ContainsAny(raw, ".．。") &&
		(strings.Contains(lower, "icp") || strings.Contains(raw, "备案")) {
		return parseICPScope(raw)
	}
	return parseKeywordScope(raw)
}

func scopeHostname(raw string) (string, error) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if strings.HasPrefix(candidate, "//") {
		candidate = "http:" + candidate
	} else if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Host == "" {
		if err == nil {
			err = fmt.Errorf("missing hostname")
		}
		return "", err
	}
	host := strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	return validateASCIIDomain(host)
}

func validateASCIIDomain(host string) (string, error) {
	assert.That(host != "", "domain host must not be empty")
	asciiHost, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", err
	}
	asciiHost = strings.ToLower(asciiHost)
	if len(asciiHost) > 253 {
		return "", fmt.Errorf("domain exceeds 253 characters")
	}
	labels := strings.Split(asciiHost, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain needs at least two labels")
	}
	for _, label := range labels {
		if err := validateDomainLabel(label); err != nil {
			return "", err
		}
	}
	assert.That(asciiHost != "", "validated domain must not be empty")
	return asciiHost, nil
}

func validateDomainLabel(label string) error {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("invalid domain label")
	}
	for _, r := range label {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return fmt.Errorf("domain contains invalid characters")
		}
	}
	assert.That(len(label) <= 63, "valid domain label cannot exceed 63 bytes")
	return nil
}

func formatSingleIPNet(ip net.IP) string {
	assert.That(ip != nil, "IP address must not be nil")
	if ip.To4() != nil {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

// ParseScopeLine parses and validates one domain, IP, or CIDR scope entry.
func ParseScopeLine(line string) (ParsedScope, error) {
	raw := strings.TrimSpace(line)
	r := ParsedScope{Raw: raw}
	if raw == "" {
		return r, fmt.Errorf("empty line")
	}
	if _, ipnet, err := net.ParseCIDR(raw); err == nil {
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones < 16 {
			return r, fmt.Errorf("network range too wide (IPv4 requires >= /16): %s", raw)
		}
		if bits == 128 && ones < 32 {
			return r, fmt.Errorf("network range too wide (IPv6 requires >= /32): %s", raw)
		}
		r.Kind, r.Net = "cidr", ipnet.String()
		return r, nil
	}
	if ip := net.ParseIP(raw); ip != nil {
		r.Kind, r.Net = "ip", formatSingleIPNet(ip)
		return r, nil
	}
	host, err := scopeHostname(raw)
	if err != nil {
		return r, fmt.Errorf("not recognized as a valid domain/IP/CIDR: %s", raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		r.Kind, r.Net = "ip", formatSingleIPNet(ip)
		return r, nil
	}
	if looksLikeIPAddress(host) {
		return r, fmt.Errorf("invalid IP: %s", raw)
	}
	if strings.Contains(raw, "-") && strings.Count(raw, ".") >= 6 {
		return r, fmt.Errorf("use CIDR notation for IP ranges (e.g. 1.2.3.0/24): %s", raw)
	}
	d := DomainKey(host)
	if suf, icann := publicsuffix.PublicSuffix(d); icann && suf == d {
		return r, fmt.Errorf("a bare TLD cannot be used as a scope: %s", raw)
	}
	r.Kind, r.Domain = "domain", d
	assert.That(r.Kind == "domain", "precondition failed: r.Kind == 'domain'")
	assert.That(r.Domain != "", "precondition failed: r.Domain != ''")
	return r, nil
}
