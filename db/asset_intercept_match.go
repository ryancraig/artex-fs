package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// AssetInterceptKindLabel returns a readable label for a rule kind.
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "fuzzy_domain":
		return "domain (fuzzy)"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	assert.That(kind != "cidr", "known kind handled above")
	return kind
}

// Reason formats a readable message for a rule match.
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("matched asset intercept rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	assert.That(s != "", "rule match reason must not be empty")
	return s
}

func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		return matchExactFold(domains, p)
	case "exact_ip":
		return matchExactTrim(ips, p)
	case "exact_url":
		return matchExactTrim(urls, p)
	case "fuzzy_domain":
		return matchFuzzyFold(domains, p)
	case "fuzzy_ip":
		return matchFuzzyRaw(ips, p)
	case "fuzzy_url":
		return matchFuzzyFold(urls, p)
	case "cidr":
		return matchCIDRList(ips, p)
	}
	return "", false
}

func matchExactFold(items []string, pattern string) (string, bool) {
	assert.That(pattern != "", "exact fold pattern must not be empty")
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(item), pattern) {
			return item, true
		}
	}
	return "", false
}

func matchExactTrim(items []string, pattern string) (string, bool) {
	assert.That(pattern != "", "exact pattern must not be empty")
	for _, item := range items {
		if strings.TrimSpace(item) == pattern {
			return item, true
		}
	}
	return "", false
}

func matchFuzzyFold(items []string, pattern string) (string, bool) {
	assert.That(pattern != "", "fuzzy fold pattern must not be empty")
	lp := strings.ToLower(pattern)
	for _, item := range items {
		if item != "" && strings.Contains(strings.ToLower(item), lp) {
			return item, true
		}
	}
	return "", false
}

func matchFuzzyRaw(items []string, pattern string) (string, bool) {
	assert.That(pattern != "", "fuzzy pattern must not be empty")
	for _, item := range items {
		if item != "" && strings.Contains(item, pattern) {
			return item, true
		}
	}
	return "", false
}

func matchCIDRList(ips []string, pattern string) (string, bool) {
	assert.That(pattern != "", "CIDR pattern must not be empty")
	_, ipnet, err := net.ParseCIDR(pattern)
	if err != nil {
		return "", false
	}
	for _, ip := range ips {
		if pip := net.ParseIP(strings.TrimSpace(ip)); pip != nil && ipnet.Contains(pip) {
			return ip, true
		}
	}
	return "", false
}

// MatchAssetInterceptRules returns the first enabled rule that matches the candidates.
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			assert.That(r.Enabled, "matched intercept rule must be enabled")
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

func appendNonEmptyCandidate(dst *[]string, s string) {
	assert.That(dst != nil, "candidate slice pointer must not be nil")
	if s = strings.TrimSpace(s); s != "" {
		*dst = append(*dst, s)
	}
}

func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	assert.That(a != nil, "asset must not be nil")
	appendNonEmptyCandidate(&domains, a.Domain)
	appendNonEmptyCandidate(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		appendNonEmptyCandidate(&domains, d)
	}
	appendNonEmptyCandidate(&ips, a.IP)
	appendNonEmptyCandidate(&urls, a.URL)
	appendAssetURLHost(a.URL, &domains, &ips)
	assert.That(len(urls) <= 1, "single asset yields at most one URL")
	return domains, ips, urls
}

func appendAssetURLHost(rawURL string, domains, ips *[]string) {
	assert.That(domains != nil, "domains must not be nil")
	assert.That(ips != nil, "ips must not be nil")
	if rawURL == "" {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	h := u.Hostname()
	if h == "" {
		return
	}
	if net.ParseIP(h) != nil {
		appendNonEmptyCandidate(ips, h)
		return
	}
	appendNonEmptyCandidate(domains, h)
}

// InterceptLabel returns a short display identifier for an asset.
func (a *Asset) InterceptLabel() string {
	assert.That(a != nil, "asset must not be nil")
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	out := fmt.Sprintf("asset#%d[%s] %s", a.ID, a.Type, target)
	assert.That(out != "", "asset intercept label must not be empty")
	return out
}

func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision holds the verdict of the asset intercept gate.
type AssetGateDecision struct {
	Allowed bool
	Reason  string
}

// EvaluateAssetGate checks block rules first and then enabled allow rules.
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "outside the task's allowed (whitelist) scope; testing is not permitted"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit describes one asset rejected by the intercept gate.
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string
}

// Describe formats the asset label and why the gate blocked it.
func (h AssetInterceptHit) Describe() string {
	assert.That(h.Asset != nil, "intercept hit asset must not be nil")
	out := fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
	assert.That(out != "", "intercept hit description must not be empty")
	return out
}

// ListAssetInterceptRules returns all global asset intercept rules.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept evaluates the block and allow gates for every listed asset ID.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, splitErr := s.TaskInterceptRulesSplit(taskID)
		if splitErr != nil {
			return nil, splitErr
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	assert.That(len(hits) <= len(assets), "intercept hits cannot exceed checked assets")
	return hits, nil
}
