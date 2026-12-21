package db

import (
	"fmt"
	"testing"
	"time"
)

// TestParseScopeLine checks how the parser classifies scope lines without a database.
func TestParseScopeLine(t *testing.T) {
	cases := []struct {
		in      string
		kind    string
		wantErr bool
	}{
		{"example.com", "domain", false},
		{"https://sub.example.com/path", "domain", false},
		{"1.2.3.4", "ip", false},
		{"10.0.0.0/8", "", true},
		{"198.51.100.0/24", "cidr", false},
		{"co.uk", "", true},
		{"not a host", "", true},
		{"1.2.3.1-1.2.3.9", "", true},
	}
	for _, c := range cases {
		r, err := ParseScopeLine(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseScopeLine(%q) want error, got %+v", c.in, r)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseScopeLine(%q) unexpected error: %v", c.in, err)
			continue
		}
		if r.Kind != c.kind {
			t.Errorf("ParseScopeLine(%q) kind=%q want %q", c.in, r.Kind, c.kind)
		}
	}
}

type autoScopeCase struct {
	name       string
	input      string
	kind       string
	normalized string
	wantErr    bool
}

func assertAutoScopeCase(t *testing.T, tc autoScopeCase) {
	t.Helper()
	rule, err := ParseAutoScopeLine(tc.input)
	if tc.wantErr {
		if err == nil {
			t.Fatalf("ParseAutoScopeLine(%q) = %+v, want error", tc.input, rule)
		}
		return
	}
	if err != nil {
		t.Fatalf("ParseAutoScopeLine(%q): %v", tc.input, err)
	}
	if rule.Kind != tc.kind {
		t.Fatalf("kind=%q want %q", rule.Kind, tc.kind)
	}
	got := rule.Value
	switch rule.Kind {
	case "domain":
		got = rule.Domain
	case "ip", "cidr":
		got = rule.Net
	}
	if got != tc.normalized {
		t.Fatalf("normalized=%q want %q", got, tc.normalized)
	}
}

func TestParseAutoScopeLine(t *testing.T) {
	credURL := "https://" + "user" + ":" + "pass" + "@example.com/path"
	cases := []autoScopeCase{
		{name: "domain", input: "example.com", kind: "domain", normalized: "example.com"},
		{name: "url", input: "https://sub.example.com/path", kind: "domain", normalized: "sub.example.com"},
		{name: "url query", input: "https://example.com/path?source=x", kind: "domain", normalized: "example.com"},
		{name: "url credentials", input: credURL, kind: "domain", normalized: "example.com"},
		{name: "url ip", input: "http://203.0.113.10/path", kind: "ip", normalized: "203.0.113.10/32"},
		{name: "ipv4", input: "203.0.113.10", kind: "ip", normalized: "203.0.113.10/32"},
		{name: "ipv6", input: "2001:db8::10", kind: "ip", normalized: "2001:db8::10/128"},
		{name: "cidr", input: "198.51.100.0/24", kind: "cidr", normalized: "198.51.100.0/24"},
		{name: "icp latin", input: "京 ICP备 123号", kind: "icp", normalized: "京icp备123号"},
		{name: "icp chinese", input: "沪网备案 9988", kind: "icp", normalized: "沪网备案9988"},
		{name: "icp domain", input: "icp.example.com", kind: "domain", normalized: "icp.example.com"},
		{name: "icp url query", input: "https://example.com/path?icp=1", kind: "domain", normalized: "example.com"},
		{name: "icp with domain text", input: "备案 www.example.com", kind: "keyword", normalized: "备案 www.example.com"},
		{name: "icp with version text", input: "某公司 ICP v1.0", kind: "keyword", normalized: "某公司 icp v1.0"},
		{name: "icp fullwidth dot", input: "备案 例．com", kind: "keyword", normalized: "备案 例．com"},
		{name: "keyword", input: "  ACME   Security  ", kind: "keyword", normalized: "acme security"},
		{name: "colon keyword", input: "ACME: Cloud: Security", kind: "keyword", normalized: "acme: cloud: security"},
		{name: "empty", input: "  ", wantErr: true},
		{name: "invalid cidr", input: "10.0.0.0/not-a-prefix", wantErr: true},
		{name: "invalid ipv4", input: "999.0.0.1", wantErr: true},
		{name: "invalid ipv6", input: "2001:db8::zz", wantErr: true},
		{name: "invalid ipv6 cidr", input: "2001:db8::zz/64", wantErr: true},
		{name: "overbroad cidr", input: "10.0.0.0/8", wantErr: true},
		{name: "bare suffix", input: "co.uk", wantErr: true},
		{name: "empty domain label", input: "foo..example.com", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { assertAutoScopeCase(t, tc) })
	}
}

func assertAssetCompanySource(t *testing.T, d *DB, id, want int64, source string) {
	t.Helper()
	var got *int64
	var gotSource string
	mustScan(t, d.queryRowBG(`SELECT company_id,company_source FROM assets WHERE id=$1`, id), &got, &gotSource)
	if got == nil || *got != want || gotSource != source {
		t.Fatalf("asset %d company=%v source=%q, want %d/%q", id, got, gotSource, want, source)
	}
}

func TestExplicitCompanyAttributionSurvivesScopeRebuild(t *testing.T) {
	d, as, cs := testSetup(t)
	defer closeDBForTest(d)

	stamp := time.Now().UnixNano()
	explicitCompany, _, err := cs.UpsertCompany(fmt.Sprintf("Explicit Attribution %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	autoCompany, _, err := cs.UpsertCompany(fmt.Sprintf("Automatic Attribution %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, explicitCompany)
	defer cleanupCompany(d, autoCompany)

	domain := fmt.Sprintf("explicit-%d.invalid", stamp)
	icp := fmt.Sprintf("ICP-%d", stamp)
	network := fmt.Sprintf("2001:db8:%x::/64", uint64(stamp)&0xffff)
	ip := fmt.Sprintf("2001:db8:%x::10", uint64(stamp)&0xffff)

	var assetID int64
	mustScan(t, d.queryRowBG(`INSERT INTO assets(type,domain,root_domain,company_id)
		VALUES ('root_domain',$1,$1,$2) RETURNING id`, domain, explicitCompany), &assetID)
	defer deleteAsset(d, assetID)
	appID, err := as.UpsertApp(UpsertAppReq{
		Name: fmt.Sprintf("explicit-app-%d", stamp), ICP: icp, CompanyID: &explicitCompany,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, appID)
	autoAssetID, err := as.UpsertIP(UpsertIPReq{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, autoAssetID)

	rules := []ScopeInput{
		{Kind: "domain", Value: domain},
		{Kind: "icp", Value: icp},
		{Kind: "cidr", Value: network},
	}
	if added, _, invalid, errs := cs.AddScopeInputs(autoCompany, rules, "test"); added != len(rules) || invalid != 0 {
		t.Fatalf("AddScopeInputs: added=%d invalid=%d errors=%v", added, invalid, errs)
	}
	assertAssetCompanySource(t, d, assetID, explicitCompany, "explicit")
	assertAssetCompanySource(t, d, appID, explicitCompany, "explicit")
	assertAssetCompanySource(t, d, autoAssetID, autoCompany, "scope")
	assertExplicitAttributionAfterRebuild(t, d, cs, explicitCompany, autoCompany, assetID, appID, autoAssetID, domain, icp, stamp)
}

func assertExplicitAttributionAfterRebuild(t *testing.T, d *DB, cs *CompanyStore, explicitCompany, autoCompany, assetID, appID, autoAssetID int64, domain, icp string, stamp int64) {
	t.Helper()
	if _, invalid, errs := cs.UpdateScopeInputs(autoCompany, []ScopeInput{
		{Kind: "domain", Value: fmt.Sprintf("replacement-%d.invalid", stamp)},
	}, "test"); invalid != 0 || len(errs) != 0 {
		t.Fatalf("UpdateScopeInputs: invalid=%d errors=%v", invalid, errs)
	}
	assertAssetCompanySource(t, d, assetID, explicitCompany, "explicit")
	assertAssetCompanySource(t, d, appID, explicitCompany, "explicit")
	var autoCompanyID *int64
	var autoSource string
	mustScan(t, d.queryRowBG(`SELECT company_id,company_source FROM assets WHERE id=$1`, autoAssetID), &autoCompanyID, &autoSource)
	if autoCompanyID != nil || autoSource != "scope" {
		t.Fatalf("automatic asset was not detached: company=%v source=%q", autoCompanyID, autoSource)
	}
	if err := cs.RecomputeAttribution(); err != nil {
		t.Fatal(err)
	}
	assertAssetCompanySource(t, d, assetID, explicitCompany, "explicit")
	assertAssetCompanySource(t, d, appID, explicitCompany, "explicit")
	if _, invalid, errs := cs.UpdateScopeInputs(autoCompany, []ScopeInput{
		{Kind: "domain", Value: domain},
		{Kind: "icp", Value: icp},
	}, "test"); invalid != 0 || len(errs) != 0 {
		t.Fatalf("restore fallback scope: invalid=%d errors=%v", invalid, errs)
	}
	if err := cs.DeleteCompany(explicitCompany); err != nil {
		t.Fatal(err)
	}
	assertAssetCompanySource(t, d, assetID, autoCompany, "scope")
	assertAssetCompanySource(t, d, appID, autoCompany, "scope")
}

func TestParseStructuredCompanyScope(t *testing.T) {
	icp, err := ParseScopeInput(ScopeInput{Kind: "ICP", Value: " 京ICP 备 123号-1\t"})
	if err != nil {
		t.Fatalf("parse ICP: %v", err)
	}
	if icp.Kind != "icp" || icp.Value != "京icp备123号-1" {
		t.Fatalf("unexpected normalized ICP: %+v", icp)
	}
	keyword, err := ParseScopeInput(ScopeInput{Kind: "keyword", Value: "  ACME   Security  "})
	if err != nil {
		t.Fatalf("parse keyword: %v", err)
	}
	if keyword.Value != "acme security" {
		t.Fatalf("unexpected normalized keyword: %+v", keyword)
	}
	if _, err = ParseScopeInput(ScopeInput{Kind: "ip", Value: "example.com"}); err == nil {
		t.Fatal("typed IP accepted a domain")
	}
}

func assertAssetCompanyOptional(t *testing.T, d *DB, assetID int64, want *int64) {
	t.Helper()
	var got *int64
	mustScan(t, d.queryRowBG(`SELECT company_id FROM assets WHERE id=$1`, assetID), &got)
	if want == nil && got != nil {
		t.Fatalf("asset %d attributed by keyword: %d", assetID, *got)
	}
	if want != nil && (got == nil || *got != *want) {
		t.Fatalf("asset %d company=%v want %d", assetID, got, *want)
	}
}

func TestCompanyICPAttribution(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { closeDBForTest(d) })

	var suffix int64
	mustScan(t, d.queryRowBG(`SELECT COALESCE(MAX(id),0)+1 FROM companies`), &suffix)
	cs := d.Companies()
	as := d.Assets()
	companyID, _, err := cs.UpsertCompany(fmt.Sprintf("ICP Scope Co %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, cleanErr := d.execBG(`DELETE FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]`, suffix); cleanErr != nil {
			t.Errorf("failed to clean up test assets: %v", cleanErr)
		}
		if _, cleanErr := d.execBG(`DELETE FROM companies WHERE id=$1`, companyID); cleanErr != nil {
			t.Errorf("failed to clean up test companies: %v", cleanErr)
		}
	})

	added, _, invalid, errs := cs.AddScopeInputs(companyID, []ScopeInput{
		{Kind: "icp", Value: "京 ICP备 998877号"},
		{Kind: "keyword", Value: "ICP Scope"},
	}, "unit test")
	if added != 2 || invalid != 0 || len(errs) != 0 {
		t.Fatalf("add structured scope: added=%d invalid=%d errors=%v", added, invalid, errs)
	}
	rootID, err := as.UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("icp-scope-%d.example", suffix), ICP: "京icp备998877号", TaskID: suffix,
	})
	if err != nil {
		t.Fatal(err)
	}
	appID, err := as.UpsertApp(UpsertAppReq{
		Name: fmt.Sprintf("ICP Scope Keyword Only %d", suffix), TaskID: suffix,
	})
	if err != nil {
		t.Fatal(err)
	}
	icpAppID, err := as.UpsertApp(UpsertAppReq{
		Name: fmt.Sprintf("ICP Matched App %d", suffix), ICP: " 京 ICP备 998877号 ", TaskID: suffix,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAssetCompanyOptional(t, d, rootID, &companyID)
	assertAssetCompanyOptional(t, d, appID, nil)
	assertAssetCompanyOptional(t, d, icpAppID, &companyID)
}

// TestCompanyScopeAttribution verifies insert-time and backfill company scope rules.
func TestCompanyScopeAttribution(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	as := d.Assets()
	cs := d.Companies()

	var startMax int64
	if err = d.queryRowBG(`SELECT COALESCE(MAX(id),0) FROM assets`).Scan(&startMax); err != nil {
		closeDBForTest(d)
		t.Fatalf("startMax: %v", err)
	}
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM assets WHERE id > $1`, startMax)
		closeDBForTest(d)
	})

	uniq := startMax + 1
	root := fmt.Sprintf("scopetest%d.com", uniq)
	sub := "api." + root
	ipIn := "198.51.100.9"
	ipOut := "203.0.113.9"
	outDomain := fmt.Sprintf("other%d.net", uniq)

	cid, _, err := cs.UpsertCompany(fmt.Sprintf("ScopeCo %d", uniq), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	preID, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: sub})
	if err != nil {
		t.Fatalf("pre upsert: %v", err)
	}
	assertAssetCompanyOptional(t, d, preID, nil)
	cs.AddScope(cid, []string{root, "198.51.100.0/24"}, "unit test")
	assertAssetCompanyOptional(t, d, preID, &cid)

	ipInID, err := as.UpsertIP(UpsertIPReq{IP: ipIn})
	if err != nil {
		t.Fatalf("UpsertIP in: %v", err)
	}
	assertAssetCompanyOptional(t, d, ipInID, &cid)
	sub2ID, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: "www." + root})
	if err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	assertAssetCompanyOptional(t, d, sub2ID, &cid)
	outID, err := as.UpsertRootDomain(UpsertRootDomainReq{Domain: outDomain})
	if err != nil {
		t.Fatalf("UpsertRootDomain out: %v", err)
	}
	assertAssetCompanyOptional(t, d, outID, nil)
	ipOutID, err := as.UpsertIP(UpsertIPReq{IP: ipOut})
	if err != nil {
		t.Fatalf("UpsertIP out: %v", err)
	}
	assertAssetCompanyOptional(t, d, ipOutID, nil)
}
