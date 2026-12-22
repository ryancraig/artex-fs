package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAssetUpsertWaitsForCompanyScopeMutation(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer closeDBForTest(d)

	stamp := time.Now().UnixNano()
	domain := fmt.Sprintf("scope-lock-%d.example", stamp)
	oldCompany, _, err := companies.UpsertCompany(fmt.Sprintf("Scope Lock Old %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	newCompany, _, err := companies.UpsertCompany(fmt.Sprintf("Scope Lock New %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM assets WHERE domain = $1`, domain)
		cleanupExec(d, `DELETE FROM companies WHERE id IN ($1,$2)`, oldCompany, newCompany)
	})
	if added, _, invalid, validationErrors, addErr := companies.AddScopeInputsChecked(oldCompany, []ScopeInput{
		{Kind: "domain", Value: domain},
	}, "test"); addErr != nil || added != 1 || invalid != 0 || len(validationErrors) != 0 {
		t.Fatalf("seed old scope: added=%d invalid=%d validation=%v err=%v", added, invalid, validationErrors, addErr)
	}

	mutation, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(mutation)
	if err = lockCompanyScopeMutation(t.Context(), mutation); err != nil {
		t.Fatal(err)
	}
	if _, err = execTx(context.Background(), mutation, `DELETE FROM company_scope WHERE company_id=$1 AND kind='domain' AND domain=$2`, oldCompany, domain); err != nil {
		t.Fatal(err)
	}
	if _, err = insertScopeRuleTx(t.Context(), mutation, newCompany, ParsedScope{
		Kind: "domain", Domain: domain, Raw: domain,
	}, "test"); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	type result struct {
		id  int64
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		close(started)
		id, upErr := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain})
		resultCh <- result{id: id, err: upErr}
	}()
	<-started
	select {
	case got := <-resultCh:
		t.Fatalf("asset upsert escaped scope mutation lock: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}

	if err = mutation.Commit(); err != nil {
		t.Fatal(err)
	}
	var got result
	select {
	case got = <-resultCh:
	case <-time.After(3 * time.Second):
		t.Fatal("asset upsert did not resume after scope mutation committed")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	var companyID *int64
	mustScan(t, d.queryRowBG(`SELECT company_id FROM assets WHERE id=$1`, got.id), &companyID)
	if companyID == nil || *companyID != newCompany {
		t.Fatalf("asset retained stale company: got=%v want=%d", companyID, newCompany)
	}
}

func assertAssetsCompany(t *testing.T, d *DB, stage string, want int64, ids ...int64) {
	t.Helper()
	for _, id := range ids {
		var got *int64
		mustScan(t, d.queryRowBG(`SELECT company_id FROM assets WHERE id=$1`, id), &got)
		if got == nil || *got != want {
			t.Fatalf("%s asset %d company=%v want=%d", stage, id, got, want)
		}
	}
}

func assertResolvedCompany(t *testing.T, label string, want int64, got *int64, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s resolve: %v", label, err)
	}
	if got == nil || *got != want {
		t.Fatalf("%s resolve=%v want lowest company id %d", label, got, want)
	}
}

func TestResolveAndRecomputeUseStableCompanyIDTieBreak(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer closeDBForTest(d)

	stamp := time.Now().UnixNano()
	first, _, err := companies.UpsertCompany(fmt.Sprintf("Tie Break First %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := companies.UpsertCompany(fmt.Sprintf("Tie Break Second %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	want := min(first, second)
	domain := fmt.Sprintf("tie-break-%d.example", stamp)
	segment := uint64(stamp) & 0xffff
	network := fmt.Sprintf("2001:db8:%x:1::/64", segment)
	ip := fmt.Sprintf("2001:db8:%x:1::42", segment)
	icp := fmt.Sprintf("ICP-TIE-%d", stamp)
	appName := fmt.Sprintf("Tie Break App %d", stamp)
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM assets WHERE domain=$1 OR ip=$2 OR app_name=$3`, domain, ip, appName)
		cleanupExec(d, `DELETE FROM companies WHERE id IN ($1,$2)`, first, second)
	})

	rules := []ScopeInput{
		{Kind: "domain", Value: domain},
		{Kind: "cidr", Value: network},
		{Kind: "icp", Value: icp},
	}
	for _, companyID := range []int64{second, first} {
		added, _, invalid, validationErrors, addErr := companies.AddScopeInputsChecked(companyID, rules, "test")
		if addErr != nil || added != len(rules) || invalid != 0 || len(validationErrors) != 0 {
			t.Fatalf("add company %d rules: added=%d invalid=%d validation=%v err=%v", companyID, added, invalid, validationErrors, addErr)
		}
	}

	got, err := companies.ResolveCompany(domain, "")
	assertResolvedCompany(t, "domain", want, got, err)
	got, err = companies.ResolveCompany("", ip)
	assertResolvedCompany(t, "network", want, got, err)
	got, err = companies.ResolveCompanyWithICP("", "", icp)
	assertResolvedCompany(t, "icp", want, got, err)

	rootID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	ipID, err := assets.UpsertIP(UpsertIPReq{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	appID, err := assets.UpsertApp(UpsertAppReq{Name: appName, ICP: icp})
	if err != nil {
		t.Fatal(err)
	}
	assertAssetsCompany(t, d, "live", want, rootID, ipID, appID)
	if err = companies.RecomputeAttribution(); err != nil {
		t.Fatal(err)
	}
	assertAssetsCompany(t, d, "recomputed", want, rootID, ipID, appID)
}

func TestCompanyScopeLimitsAndCheckedErrors(t *testing.T) {
	boundary := strings.Repeat("界", MaxCompanyScopeRawRunes)
	if err := ValidateCompanyScopeInputBounds([]ScopeInput{{Kind: "keyword", Value: boundary}}); err != nil {
		t.Fatalf("exact raw rune boundary rejected: %v", err)
	}
	var validationErr *CompanyScopeValidationError
	if err := ValidateCompanyScopeInputBounds([]ScopeInput{{Kind: "keyword", Value: boundary + "界"}}); !errors.As(err, &validationErr) {
		t.Fatalf("oversized raw value error=%v want CompanyScopeValidationError", err)
	}
	if err := ValidateCompanyScopeInputBounds(make([]ScopeInput, 1000)); err != nil {
		t.Fatalf("rule count should be unbounded, got %v", err)
	}

	d, _, companies := testSetup(t)
	defer closeDBForTest(d)
	stamp := time.Now().UnixNano()
	companyID, _, err := companies.UpsertCompany(fmt.Sprintf("Scope Limits %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, companyID)
	const bulk = 300
	rules := make([]ScopeInput, bulk)
	for i := range rules {
		rules[i] = ScopeInput{Kind: "keyword", Value: fmt.Sprintf("limit-%d-%d", stamp, i)}
	}
	if added, _, _, _, addErr := companies.AddScopeInputsChecked(companyID, rules, "test"); addErr != nil || added != bulk {
		t.Fatalf("bulk scope insert: added=%d want=%d err=%v", added, bulk, addErr)
	}
	if added, _, _, _, addErr := companies.AddScopeInputsChecked(companyID, []ScopeInput{
		{Kind: "keyword", Value: fmt.Sprintf("limit-%d-extra", stamp)},
	}, "test"); added != 1 || addErr != nil {
		t.Fatalf("append past the old cap: added=%d err=%v", added, addErr)
	}
	var count int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM company_scope WHERE company_id=$1`, companyID), &count)
	if count != bulk+1 {
		t.Fatalf("scope count=%d want=%d", count, bulk+1)
	}

	missingID := companyID + 1_000_000_000
	if _, _, _, _, addErr := companies.AddScopeInputsChecked(missingID, nil, "test"); !errors.Is(addErr, ErrCompanyNotFound) {
		t.Fatalf("missing add error=%v want ErrCompanyNotFound", addErr)
	}
	if _, _, _, updErr := companies.UpdateScopeInputsChecked(missingID, nil, "test"); !errors.Is(updErr, ErrCompanyNotFound) {
		t.Fatalf("missing update error=%v want ErrCompanyNotFound", updErr)
	}
	if _, delErr := companies.DeleteCompanyWithAssets(missingID, true); !errors.Is(delErr, ErrCompanyNotFound) {
		t.Fatalf("missing delete error=%v want ErrCompanyNotFound", delErr)
	}
}

func TestCompanyScopeCheckedReturnsSystemErrorSeparately(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	companies := d.Companies()
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, _, validationErrors, err := companies.AddScopeInputsChecked(1, nil, "test")
	if err == nil {
		t.Fatal("closed database did not return a system error")
	}
	if len(validationErrors) != 0 {
		t.Fatalf("system error leaked into validation errors: %v", validationErrors)
	}
	var validationErr *CompanyScopeValidationError
	if errors.As(err, &validationErr) || errors.Is(err, ErrCompanyNotFound) {
		t.Fatalf("system error misclassified: %v", err)
	}
}
