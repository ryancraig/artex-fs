package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxScopeTargets  = 512
	maxScopeJSONWalk = 20000
)

var (
	scopeURLRe      = regexp.MustCompile(`(?i)\b(?:https?|wss?|ssh|sftp|ftps?|tcp|tls|ldaps?|smb|rdp|redis|mysql|postgres(?:ql)?|mongodb)://[^\s"'<>\]\)]+`) // semscope: allow(NASA-P10-06) compiled regexp constant
	scopeHostPortRe = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9._-]{1,120}:\d{1,5})\b`)                                                                   // semscope: allow(NASA-P10-06) compiled regexp constant
	scopeRangeRe    = regexp.MustCompile(`^[0-9*,-]+(?:\.[0-9*,-]+){3}$`)                                                                                    // semscope: allow(NASA-P10-06) compiled regexp constant
	scopeHostRe     = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}$`)                                                       // semscope: allow(NASA-P10-06) compiled regexp constant
)

// scopeTarget is one address that a tool call can connect to.
type scopeTarget struct {
	host   string
	port   int
	prefix netip.Prefix
	reason string // set when the guard cannot read the address
}

// CheckToolInput inspects the targets in a tool input before the tool runs. It
// refuses an input that it cannot read.
func (e *ScopeEnforcer) CheckToolInput(toolName string, input []byte) (blocked bool, reason string) {
	if e == nil {
		return false, ""
	}
	targets, err := toolTargets(toolName, input)
	if err != nil {
		return true, "the scope guard cannot read the tool input: " + err.Error()
	}
	if len(targets) > maxScopeTargets {
		return true, fmt.Sprintf("the tool input has more than %d targets", maxScopeTargets)
	}
	for _, target := range targets {
		if reason := e.checkScopeTarget(target); reason != "" {
			return true, reason
		}
	}
	assert.That(!blocked, "allowed input must not report blocked")
	return false, ""
}

func (e *ScopeEnforcer) checkScopeTarget(target scopeTarget) string {
	assert.That(e != nil, "scope enforcer must not be nil")
	if target.reason != "" {
		return target.reason
	}
	if target.prefix.IsValid() {
		return e.checkPrefix(target.prefix)
	}
	return e.CheckTarget(target.host, target.port)
}

// IsNetworkTool reports whether the tool toolName can connect to a target.
func IsNetworkTool(toolName string) bool {
	switch toolName {
	case "Bash", "shell_open", "Monitor", "shell_send", "WebFetch", "deepseek_fetch":
		return true
	}
	return strings.HasPrefix(toolName, "mcp__")
}

// toolTargets lists the targets of the tools that can use the network. The
// graph, file and evidence tools of Lantern do not connect to a target.
func toolTargets(toolName string, input []byte) ([]scopeTarget, error) {
	assert.That(toolName != "", "toolName must not be empty")
	switch toolName {
	case "Bash", "shell_open", "Monitor":
		command, err := stringField(input, "command")
		if err != nil {
			return nil, err
		}
		return commandTargets(command), nil
	case "shell_send":
		text, err := stringField(input, "text")
		if err != nil {
			return nil, err
		}
		return commandTargets(text), nil
	case "WebFetch", "deepseek_fetch":
		raw, err := stringField(input, "url")
		if err != nil {
			return nil, err
		}
		return urlFieldTargets(raw), nil
	}
	if strings.HasPrefix(toolName, "mcp__") {
		return jsonTargets(input)
	}
	return nil, nil
}

func stringField(input []byte, key string) (string, error) {
	assert.That(key != "", "field name must not be empty")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(input, &fields); err != nil {
		return "", fmt.Errorf("the input is not a JSON object")
	}
	raw, ok := fields[key]
	if !ok {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("the field %q is not a string", key)
	}
	assert.That(len(value) <= len(input), "decoded field cannot be longer than its input")
	return value, nil
}

// urlFieldTargets reads a field that must be one URL.
func urlFieldTargets(raw string) []scopeTarget {
	trimmed := strings.TrimSpace(raw)
	assert.That(len(trimmed) <= len(raw), "trimmed URL cannot grow")
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		if found := textTargets(trimmed); len(found) > 0 {
			return found
		}
		return addressTargets(trimmed, true)
	}
	return []scopeTarget{{host: u.Hostname(), port: parseURLPort(u)}}
}

// isAddressKey reports if an MCP field usually has an address without a scheme.
func isAddressKey(key string) bool {
	assert.That(len(key) <= maxScopeFileBytes, "JSON key exceeds cap")
	switch strings.ToLower(key) {
	case "url", "urls", "uri", "target", "targets", "host", "hosts", "hostname", "domain", "ip", "address", "base_url", "endpoint":
		return true
	default:
		return false
	}
}

// isPayloadKey reports if an MCP field has text for the page, not an address.
func isPayloadKey(key string) bool {
	assert.That(len(key) <= maxScopeFileBytes, "JSON key exceeds cap")
	switch strings.ToLower(key) {
	case "text", "value", "values", "element", "ref", "selector", "body", "headers", "postdata", "description":
		return true
	default:
		return false
	}
}

// jsonItem is one value in an MCP tool input and the name of its field.
type jsonItem struct {
	key   string
	value any
}

// jsonTargets reads the targets from each string of an MCP tool input.
func jsonTargets(input []byte) ([]scopeTarget, error) {
	if len(bytes.TrimSpace(input)) == 0 {
		return nil, nil
	}
	var root any
	if err := json.Unmarshal(input, &root); err != nil {
		return nil, fmt.Errorf("the input is not valid JSON")
	}
	var out []scopeTarget
	queue := []jsonItem{{value: root}}
	for i := 0; i < len(queue); i++ {
		if i >= maxScopeJSONWalk {
			return nil, fmt.Errorf("the input has more than %d values", maxScopeJSONWalk)
		}
		text, isText := queue[i].value.(string)
		if !isText {
			queue = append(queue, queue[i].children()...)
			continue
		}
		if isAddressKey(queue[i].key) {
			out = append(out, urlFieldTargets(text)...)
		} else {
			out = append(out, textTargets(text)...)
		}
	}
	assert.That(len(queue) > 0, "the root value must be in the queue")
	return out, nil
}

// children returns the values in an object or a list. It ignores payload fields.
func (item jsonItem) children() []jsonItem {
	var out []jsonItem
	switch value := item.value.(type) {
	case map[string]any:
		for key, child := range value {
			if !isPayloadKey(key) {
				out = append(out, jsonItem{key: key, value: child})
			}
		}
	case []any:
		for _, child := range value {
			out = append(out, jsonItem{key: item.key, value: child})
		}
	}
	return out
}

// textBefore returns the part of text before the first sep, or all of it.
func textBefore(text, sep string) string {
	assert.That(sep != "", "separator must not be empty")
	if i := strings.Index(text, sep); i >= 0 {
		return text[:i]
	}
	return text
}

// textTargets reads URLs, host:port pairs and IP addresses from free text.
func textTargets(text string) []scopeTarget {
	var out []scopeTarget
	urls := scopeURLRe.FindAllString(text, maxScopeTargets+1)
	for _, raw := range urls {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:)}`\\"))
		if err != nil {
			out = append(out, scopeTarget{reason: "the scope guard cannot read a URL in the tool input"})
			continue
		}
		if u.Hostname() != "" {
			out = append(out, scopeTarget{host: u.Hostname(), port: parseURLPort(u)})
		}
	}
	assert.That(len(out) <= len(urls), "one URL gives one target at most")
	rest := scopeURLRe.ReplaceAllString(text, " ")
	for _, match := range scopeHostPortRe.FindAllString(rest, maxScopeTargets+1) {
		if target, ok := hostPortTarget(match); ok {
			out = append(out, target)
		}
	}
	for _, token := range strings.FieldsFunc(rest, isTextSeparator) {
		out = append(out, addressTargets(token, false)...)
	}
	return out
}

func isTextSeparator(r rune) bool {
	return strings.ContainsRune(" \t\r\n\"'`;|&()<>{}=@$", r)
}

func hostPortTarget(raw string) (scopeTarget, bool) {
	assert.That(raw != "", "host:port text must not be empty")
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return scopeTarget{}, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || !looksLikeHost(host) {
		return scopeTarget{}, false
	}
	assert.That(host != "", "host must not be empty")
	return scopeTarget{host: host, port: port}, true
}

// looksLikeHost refuses text such as the time 12:30 or the ratio 16:9.
func looksLikeHost(host string) bool {
	assert.That(len(host) <= 256, "host text exceeds cap")
	return strings.ContainsFunc(host, func(r rune) bool { return r < '0' || r > '9' })
}

// addressTargets reads one token as an IP address, a CIDR or an IP range. With
// names, it also reads the token as a host name.
func addressTargets(token string, names bool) []scopeTarget {
	token = strings.Trim(token, "[],:.")
	if token == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(token); err == nil {
		return singleAddress(addr)
	}
	if prefix, err := netip.ParsePrefix(token); err == nil {
		return []scopeTarget{{prefix: prefix.Masked()}}
	}
	if scopeRangeRe.MatchString(token) {
		return []scopeTarget{rangeTarget(token)}
	}
	head := textBefore(token, "/")
	if addr, err := netip.ParseAddr(head); err == nil {
		return singleAddress(addr)
	}
	if host, _, err := net.SplitHostPort(head); err == nil {
		head = host
	}
	if names && isHostName(head) {
		return []scopeTarget{{host: head}}
	}
	assert.That(token != "", "token must not be empty")
	return nil
}

// singleAddress ignores 0.0.0.0 and ::, because a listener uses them.
func singleAddress(addr netip.Addr) []scopeTarget {
	assert.That(addr.IsValid(), "address must be valid")
	if addr.IsUnspecified() {
		return nil
	}
	return []scopeTarget{{host: addr.WithZone("").Unmap().String()}}
}

// rangeTarget reads the nmap form 192.0.2.10-20. It refuses each other form,
// because the guard cannot compare it with the policy.
func rangeTarget(token string) scopeTarget {
	assert.That(token != "", "range must not be empty")
	unreadable := scopeTarget{reason: fmt.Sprintf("the scope guard cannot read the address range %q; use CIDR notation", token)}
	first, last, found := strings.Cut(token, "-")
	if !found {
		return unreadable
	}
	start, err := netip.ParseAddr(first)
	if err != nil || !start.Is4() {
		return unreadable
	}
	end, err := strconv.Atoi(last)
	if err != nil || end > 255 {
		return unreadable
	}
	octets := start.As4()
	if end < int(octets[3]) {
		return unreadable
	}
	bits := 32
	for low, high := int(octets[3]), end; low != high && bits > 24; bits-- {
		low, high = low>>1, high>>1
	}
	prefix, err := start.Prefix(bits)
	if err != nil {
		return unreadable
	}
	assert.That(prefix.Contains(start), "range prefix must contain its first address")
	return scopeTarget{prefix: prefix}
}

// isHostName reports if token is a DNS name with a public suffix. It ignores
// suffixes that are usually file extensions in a command.
func isHostName(token string) bool {
	host := normalizeHost(token)
	if len(host) > 253 || !scopeHostRe.MatchString(host) {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	assert.That(suffix != "", "a host name must have a suffix")
	switch suffix {
	case "py", "sh", "md", "rs", "pl", "zip", "so", "cc", "ps", "mov":
		return false
	}
	return icann || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".test") || strings.HasSuffix(host, ".example") || strings.HasSuffix(host, ".lan")
}
