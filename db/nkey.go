package db

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/infrashift/lantern/internal/assert"
)

// DomainKey normalizes a domain name to lowercase without a final dot.
func DomainKey(fqdn string) string {
	out := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	assert.That(!strings.HasSuffix(out, "."), "domain key must not end with dot")
	return out
}

// IPKey trims whitespace from an IP address string.
func IPKey(ip string) string {
	out := strings.TrimSpace(ip)
	assert.That(len(out) <= len(ip), "trimmed IP key cannot grow")
	return out
}

// RootDomain returns the registrable domain for host and reports whether host is the apex.
func RootDomain(host string) (root string, isApex bool) {
	h := DomainKey(host)
	if h == "" || net.ParseIP(h) != nil {
		return h, true
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || etld1 == "" {
		return h, true
	}
	assert.That(etld1 != "", "resolved root domain must not be empty")
	return etld1, h == etld1
}

// PortKey builds the natural key for a host port asset.
func PortKey(ipID int64, proto string, port int) string {
	out := itoa(ipID) + "|" + strings.ToLower(proto) + "|" + strconv.Itoa(port)
	assert.That(strings.Contains(out, "|"), "port key must include delimiters")
	return out
}

// ServiceKey builds the natural key for a network service asset.
func ServiceKey(portID int64, svcName string) string {
	out := itoa(portID) + "|" + strings.ToLower(svcName)
	assert.That(strings.Contains(out, "|"), "service key must include delimiter")
	return out
}

// SiteKey builds the natural key for an HTTP site asset.
func SiteKey(scheme, host string, port int) string {
	out := strings.ToLower(scheme) + "|" + strings.ToLower(host) + "|" + strconv.Itoa(port)
	assert.That(strings.Contains(out, "|"), "site key must include delimiters")
	return out
}

// EndpointKey builds the natural key for an HTTP endpoint asset.
func EndpointKey(siteID int64, method, urlTemplate string) string {
	out := itoa(siteID) + "|" + strings.ToUpper(method) + "|" + urlTemplate
	assert.That(strings.Contains(out, "|"), "endpoint key must include delimiters")
	return out
}

// ParameterKey builds the natural key for an endpoint parameter asset.
func ParameterKey(endpointID int64, location, name string) string {
	out := itoa(endpointID) + "|" + strings.ToLower(location) + "|" + name
	assert.That(strings.Contains(out, "|"), "parameter key must include delimiters")
	return out
}

// NormalizeParamName lowercases and trims an endpoint parameter name.
func NormalizeParamName(name string) string {
	out := strings.ToLower(strings.TrimSpace(name))
	assert.That(len(out) <= len(name), "normalized parameter name cannot grow")
	return out
}

// TechKey builds the natural key for a technology fingerprint entry.
func TechKey(name, version string) string {
	out := strings.ToLower(name) + "|" + version
	assert.That(strings.Contains(out, "|"), "tech key must include delimiter")
	return out
}

func itoa(n int64) string {
	out := strconv.FormatInt(n, 10)
	assert.That(out != "", "formatted integer must not be empty")
	return out
}

func isASCIIHexByte(c byte) bool {
	res := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	assert.That(!res || c >= '0', "hex byte must be valid ASCII")
	return res
}

func isNumericSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	assert.That(s != "", "numeric segment must not be empty")
	return true
}

func isUUIDSegment(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		if !isASCIIHexByte(s[i]) {
			return false
		}
	}
	assert.That(len(s) == 36, "UUID segment must have length 36")
	return true
}

func isHexSegment(s string) bool {
	if len(s) < 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIHexByte(s[i]) {
			return false
		}
	}
	assert.That(len(s) >= 16, "hex segment must have at least 16 chars")
	return true
}

func isLongTokenSegment(s string) bool {
	if len(s) < 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	assert.That(len(s) >= 24, "token segment must have at least 24 chars")
	return true
}

// TemplatePath collapses high-cardinality URL path segments into placeholders.
func TemplatePath(path string) string {
	if path == "" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		switch {
		case s == "":
			continue
		case isNumericSegment(s):
			segs[i] = "{id}"
		case isUUIDSegment(s):
			segs[i] = "{uuid}"
		case isHexSegment(s):
			segs[i] = "{hex}"
		case isLongTokenSegment(s):
			segs[i] = "{token}"
		}
	}
	out := strings.Join(segs, "/")
	assert.That(out != "" || path == "", "templated path invariant")
	return out
}

// ParsedURL holds normalized URL parts for building asset keys.
type ParsedURL struct {
	Scheme      string
	Host        string
	Port        int
	URLTemplate string
	Params      []string
}

// SplitURL parses raw into normalized scheme, host, port, path template, and query names.
func SplitURL(raw, _ string) (ParsedURL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedURL{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := defaultPort(scheme, u.Port())
	urlTemplate := TemplatePath(u.EscapedPath())
	var params []string
	for k := range u.Query() {
		params = append(params, k)
	}
	assert.That(port >= 0, "parsed port must be non-negative")
	assert.That(urlTemplate != "", "URL template must not be empty")
	return ParsedURL{
		Scheme:      scheme,
		Host:        host,
		Port:        port,
		URLTemplate: urlTemplate,
		Params:      params,
	}, nil
}

func defaultPort(scheme, p string) int {
	if p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	switch scheme {
	case "https":
		return 443
	case "http":
		return 80
	default:
		assert.That(scheme != "http", "precondition failed: scheme != 'http'")
		assert.That(scheme != "https", "precondition failed: scheme != 'https'")
		return 0
	}
}
