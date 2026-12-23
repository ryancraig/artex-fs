package db

import (
	"fmt"
	"net"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// ErrScopeNotDiscovered marks an agent scope write that this task does not back.
const ErrScopeNotDiscovered = sentinelError("scope entry is not backed by this task")

const (
	agentScopeMinPrefixV4 = 24
	agentScopeMinPrefixV6 = 64
)

// TaskCompanyIDs returns company IDs linked to taskID and its direct source tasks.
func (s *AssetStore) TaskCompanyIDs(taskID int64) (out map[int64]bool, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	out = map[int64]bool{}
	if taskID <= 0 {
		return out, nil
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`WITH `+directTaskContextCTE+`
SELECT DISTINCT ts.company_id
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
WHERE ts.kind='company' AND ts.company_id IS NOT NULL`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, scanErr
		}
		out[id] = true
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// CheckAgentScope verifies that a task names or recorded a proposed scope entry.
func (s *AssetStore) CheckAgentScope(taskID int64, kind, domain, cidr, value string) error {
	assert.That(s != nil, "asset store must not be nil")
	if taskID <= 0 {
		return fmt.Errorf("task_id is required")
	}
	text, err := s.taskOperatorText(taskID)
	if err != nil {
		return err
	}
	found, shown, err := s.checkAgentScopeByKind(taskID, text, kind, domain, cidr, value)
	if err != nil {
		return err
	}
	if found {
		return nil
	}
	return fmt.Errorf("%w: %s %q was neither named in the task goal/description nor recorded as an asset by this task. "+
		"Scope can only grow from what this task actually finds: have a Worker confirm the target and record it with insert_assets first, "+
		"or ask the operator to add it on the task page", ErrScopeNotDiscovered, kind, shown)
}

func (s *AssetStore) checkAgentScopeByKind(taskID int64, text, kind, domain, cidr, value string) (found bool, shown string, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(taskID > 0, "task ID must be positive")
	switch kind {
	case "root_domain", "subdomain":
		if mentionsToken(text, domain) {
			return true, domain, nil
		}
		cond := `a.domain=$2`
		if kind == "root_domain" {
			cond = `(a.root_domain=$2 OR a.domain=$2)`
		}
		found, err = s.taskRecordedAsset(taskID, cond, domain)
		return found, domain, err
	case "ip", "cidr":
		found, err = s.checkAgentScopeNetwork(taskID, text, cidr)
		return found, cidr, err
	case "icp":
		if value != "" && strings.Contains(NormalizeICP(text), value) {
			return true, value, nil
		}
		found, err = s.taskRecordedAsset(taskID, `(lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g'))=$2
   OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g'))=$2)`, value)
		return found, value, err
	case "keyword":
		return value != "" && strings.Contains(strings.ToLower(text), strings.ToLower(value)), value, nil
	default:
		return false, domain, fmt.Errorf("unsupported kind: %s", kind)
	}
}

func (s *AssetStore) checkAgentScopeNetwork(taskID int64, text, cidr string) (bool, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(taskID > 0, "task ID must be positive")
	_, network, perr := net.ParseCIDR(cidr)
	if perr != nil {
		return false, fmt.Errorf("invalid ip/cidr: %s", cidr)
	}
	ones, bits := network.Mask.Size()
	if ones == bits && mentionsToken(text, network.IP.String()) {
		return true, nil
	}
	if ones != bits {
		if mentionsNetwork(text, network) {
			return true, nil
		}
		if (bits == 32 && ones < agentScopeMinPrefixV4) || (bits == 128 && ones < agentScopeMinPrefixV6) {
			return false, fmt.Errorf("%w: %s is wider than an agent may add from a discovered address (IPv4 /%d, IPv6 /%d at most); add the specific addresses, or ask the operator to add the range on the task page",
				ErrScopeNotDiscovered, cidr, agentScopeMinPrefixV4, agentScopeMinPrefixV6)
		}
	}
	return s.taskRecordedAsset(taskID, `($2::cidr >>= try_inet(a.ip) OR $2::cidr >>= try_inet(a.domain))`, cidr)
}

func tryParseAutoScopeLine(line string) (ParsedScope, bool) {
	parsed, err := ParseAutoScopeLine(line)
	if err != nil {
		return ParsedScope{}, false
	}
	assert.That(parsed.Kind != "", "parsed scope kind must not be empty")
	return parsed, true
}

// CheckAgentScopeLine runs CheckAgentScope on one untyped company scope line.
func (s *AssetStore) CheckAgentScopeLine(taskID int64, line string) error {
	assert.That(s != nil, "asset store must not be nil")
	parsed, ok := tryParseAutoScopeLine(line)
	if !ok {
		return nil
	}
	kind := parsed.Kind
	if kind == "domain" {
		kind = "root_domain"
	}
	assert.That(kind != "", "parsed scope kind must not be empty")
	return s.CheckAgentScope(taskID, kind, parsed.Domain, parsed.Net, parsed.Value)
}

func (s *AssetStore) taskOperatorText(taskID int64) (string, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	var name, goal, description string
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT COALESCE(name,''), COALESCE(goal,''), COALESCE(description,'') FROM tasks WHERE id=$1`, taskID).
		Scan(&name, &goal, &description)
	if err != nil {
		return "", fmt.Errorf("load task %d: %w", taskID, err)
	}
	return name + "\n" + goal + "\n" + description, nil
}

func (s *AssetStore) taskRecordedAsset(taskID int64, cond, arg string) (bool, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(cond != "", "SQL condition must not be empty")
	var ok bool
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT EXISTS (SELECT 1 FROM assets a WHERE $1 = ANY(a.task_ids) AND `+cond+`)`, taskID, arg).Scan(&ok)
	return ok, err
}

func isHostChar(c byte) bool {
	res := c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	assert.That(!res || c >= '-', "host char must be valid ASCII")
	return res
}

func mentionsToken(text, token string) bool {
	text, token = strings.ToLower(text), strings.ToLower(strings.TrimSpace(token))
	if token == "" {
		return false
	}
	isIP := net.ParseIP(token) != nil
	for from := 0; from < len(text); {
		i := strings.Index(text[from:], token)
		if i < 0 {
			return false
		}
		start := from + i
		if tokenBoundariesMatch(text, token, start, isIP) {
			return true
		}
		from = start + 1
	}
	return false
}

func tokenBoundariesMatch(text, token string, start int, isIP bool) bool {
	assert.That(start >= 0, "precondition failed: start >= 0")
	assert.That(start+len(token) <= len(text), "length invariant failed: start+len(token) <= len(text)")
	end := start + len(token)
	before := start == 0 || !isHostChar(text[start-1])
	if before && isIP && start > 0 && (text[start-1] == '.' || text[start-1] == ':') {
		before = false
	}
	after := end == len(text) || !isHostChar(text[end])
	if after && end+1 < len(text) && text[end] == '.' && isHostChar(text[end+1]) {
		after = false
	}
	if after && end < len(text) && text[end] == ':' && strings.Contains(token, ":") {
		after = false
	}
	return before && after
}

func isCIDRAddrChar(c byte) bool {
	return isASCIIHexByte(c) || c == ':' || c == '.'
}

func extractCIDRLiterals(text string) []string {
	var out []string
	n := len(text)
	for i := 0; i < n; {
		if !isCIDRAddrChar(text[i]) {
			i++
			continue
		}
		start := i
		for i < n && isCIDRAddrChar(text[i]) {
			i++
		}
		if i >= n || text[i] != '/' {
			continue
		}
		slash := i
		i++
		digits := 0
		for i < n && text[i] >= '0' && text[i] <= '9' && digits < 3 {
			i++
			digits++
		}
		if digits > 0 && slash > start {
			out = append(out, text[start:i])
		}
	}
	assert.That(len(out) <= n, "CIDR literals cannot exceed text bytes")
	return out
}

func mentionsNetwork(text string, network *net.IPNet) bool {
	assert.That(network != nil, "target network must not be nil")
	want := network.String()
	for _, literal := range extractCIDRLiterals(text) {
		if _, parsed, err := net.ParseCIDR(literal); err == nil && parsed.String() == want {
			return true
		}
	}
	assert.That(want != "", "network string must not be empty")
	return false
}
