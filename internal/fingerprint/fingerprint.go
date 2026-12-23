// Package fingerprint computes deterministic SHA-256 identifiers for findings.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxAssetIDs   = 256
	maxQueryKeys  = 128
	maxParamBytes = 64
)

var (
	urlRe        = regexp.MustCompile(`(?i)\b(?:https?|ssh|tcp|tls)://[^\s"'<>\]\)]+`)                                                                           // semscope: allow(NASA-P10-06) compiled regexp constant
	hostPortRe   = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9._-]{1,120}:\d{1,5})\b`)                                                                          // semscope: allow(NASA-P10-06) compiled regexp constant
	methodPathRe = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]+)`)                                                    // semscope: allow(NASA-P10-06) compiled regexp constant
	barePathRe   = regexp.MustCompile(`(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)                                                       // semscope: allow(NASA-P10-06) compiled regexp constant
	paramRe      = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`) // semscope: allow(NASA-P10-06) compiled regexp constant
	nonAlnumRe   = regexp.MustCompile(`[^a-z0-9]+`)                                                                                                              // semscope: allow(NASA-P10-06) compiled regexp constant
)

// Input holds the fields that determine a finding fingerprint.
type Input struct {
	VulnClass string
	Name      string
	Summary   string
	Evidence  string
	AssetIDs  []int64
	Location  Location
}

// Compute returns a 32-hex SHA-256 fingerprint. It uses the structured location
// when there is one, so that new words do not change the result. An older
// finding has no location: then the vulnerability class, the target and the
// endpoint in the text give the fingerprint. The result is empty when the
// position of the finding is not clear.
func Compute(in Input) string {
	if key := in.Location.key(); key != "" {
		return digest(key)
	}
	vulnClass := normalizeToken(in.VulnClass)
	if vulnClass == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	assetKey := canonicalAssetKey(in.AssetIDs, corpus)
	if assetKey == "" {
		return ""
	}
	locKey := canonicalLocationKey(corpus)
	if locKey == "" {
		return ""
	}
	assert.That(vulnClass != "" && assetKey != "", "a fingerprint must have a class and a target")
	return digest(vulnClass + "|" + assetKey + "|" + locKey)
}

func digest(raw string) string {
	assert.That(raw != "", "fingerprint source must not be empty")
	sum := sha256.Sum256([]byte(raw))
	out := hex.EncodeToString(sum[:16])
	assert.That(len(out) == 32, "fingerprint hex length must be 32")
	return out
}

// Fallback computes a stable fallback fingerprint when Compute returns empty.
func Fallback(in Input) string {
	if fp := Compute(in); fp != "" {
		return fp
	}
	vulnClass := normalizeToken(in.VulnClass)
	title := normalizeToken(in.Name)
	if title == "" {
		title = normalizeToken(in.Summary)
	}
	assert.That(!strings.Contains(vulnClass+title, "|"), "normalized text must not have a separator")
	return digest("fallback|" + vulnClass + "|" + title)
}

func normalizeToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonAlnumRe.ReplaceAllString(s, "_")
	out := strings.Trim(s, "_")
	assert.That(!strings.HasPrefix(out, "_"), "normalized token must not start with underscore")
	assert.That(!strings.HasSuffix(out, "_"), "normalized token must not end with underscore")
	return out
}

func canonicalAssetKey(assetIDs []int64, corpus string) string {
	if key := formatAssetIDs(assetIDs); key != "" {
		return key
	}
	if m := urlRe.FindString(corpus); m != "" {
		if u, err := url.Parse(strings.TrimRight(m, ".,;:)")); err == nil && u.Host != "" {
			host := strings.ToLower(u.Host)
			assert.That(host != "", "parsed URL host must not be empty")
			return "host:" + host
		}
	}
	if m := hostPortRe.FindStringSubmatch(corpus); len(m) == 2 {
		hp := strings.ToLower(m[1])
		assert.That(hp != "", "matched host:port must not be empty")
		return "host:" + hp
	}
	return ""
}

func formatAssetIDs(assetIDs []int64) string {
	if len(assetIDs) == 0 {
		return ""
	}
	limit := min(len(assetIDs), maxAssetIDs)
	ids := make([]int64, 0, limit)
	for i := 0; i < limit; i++ {
		if assetIDs[i] > 0 {
			ids = append(ids, assetIDs[i])
		}
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	ids = slices.Compact(ids)
	parts := make([]string, len(ids))
	for i := 0; i < len(ids); i++ {
		parts[i] = strconv.FormatInt(ids[i], 10)
	}
	assert.That(len(parts) > 0, "formatted asset IDs must not be empty")
	assert.That(len(parts) <= maxAssetIDs, "formatted asset IDs exceed cap")
	return "assets:" + strings.Join(parts, ",")
}

func canonicalLocationKey(corpus string) string {
	pathPart, paramPart := extractURLLocation(corpus)
	if pathPart == "" {
		if m := methodPathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathPart, paramPart = splitPathAndQuery(m[1], paramPart)
		} else if m := barePathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathPart, paramPart = splitPathAndQuery(m[1], paramPart)
		}
	}
	if paramPart == "" {
		if m := paramRe.FindStringSubmatch(corpus); len(m) == 2 {
			paramPart = strings.ToLower(strings.TrimSpace(m[1]))
		}
	}
	if pathPart == "" && paramPart == "" {
		if m := hostPortRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathPart = "svc:" + strings.ToLower(m[1])
		}
	}
	if pathPart == "" && paramPart == "" {
		return ""
	}
	assert.That(len(paramPart) <= maxParamBytes*maxQueryKeys, "parameter key exceeds cap")
	assert.That(pathPart != "" || paramPart != "", "location key requires path or param")
	return "path:" + pathPart + "|param:" + paramPart
}

func extractURLLocation(corpus string) (pathPart, paramPart string) {
	m := urlRe.FindString(corpus)
	if m == "" {
		return "", ""
	}
	u, err := url.Parse(strings.TrimRight(m, ".,;:)"))
	if err != nil {
		return "", ""
	}
	pathPart = normalizePath(u.Path)
	if pathPart == "" && (u.Scheme == "ssh" || u.Scheme == "tcp" || u.Scheme == "tls") && u.Host != "" {
		pathPart = strings.ToLower(u.Scheme) + ":" + strings.ToLower(u.Host)
	}
	paramPart = sortedQueryKeys(u.Query())
	assert.That(u.Scheme != "", "parsed URL must have a scheme")
	assert.That(pathPart == "" || !strings.HasSuffix(pathPart, "/"), "path part must not end with slash")
	return pathPart, paramPart
}

func splitPathAndQuery(raw, existingParam string) (pathPart, paramPart string) {
	pathOnly, query, hasQ := strings.Cut(raw, "?")
	pathPart = normalizePath(pathOnly)
	paramPart = existingParam
	if paramPart == "" && hasQ {
		if vals, err := url.ParseQuery(query); err == nil {
			paramPart = sortedQueryKeys(vals)
		}
	}
	assert.That(pathPart == "" || strings.HasPrefix(pathPart, "/"), "normalized path must start with slash")
	assert.That(paramPart == "" || strings.TrimSpace(paramPart) != "", "param part must not be whitespace")
	return pathPart, paramPart
}

func sortedQueryKeys(vals url.Values) string {
	if len(vals) == 0 {
		return ""
	}
	keys := make([]string, 0, min(len(vals), maxQueryKeys))
	for k := range vals {
		if len(keys) >= maxQueryKeys {
			break
		}
		if nk := strings.ToLower(strings.TrimSpace(k)); nk != "" {
			keys = append(keys, nk)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	assert.That(sort.StringsAreSorted(keys), "query keys must be sorted")
	assert.That(len(keys) <= maxQueryKeys, "query keys exceed cap")
	return strings.Join(keys, ",")
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	p = strings.TrimRight(p, "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	out := strings.ToLower(p)
	assert.That(strings.HasPrefix(out, "/"), "normalized path must begin with slash")
	assert.That(!strings.HasSuffix(out, "/"), "normalized path must not end with slash")
	return out
}
