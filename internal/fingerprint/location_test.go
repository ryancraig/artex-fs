package fingerprint

import "testing"

func TestLocationGivesAStableFingerprint(t *testing.T) {
	place := Location{Weakness: "CWE-639", Target: "shop.example.com", Method: "GET", Path: "/api/orders/17", Parameter: "id"}
	first := Compute(Input{VulnClass: "IDOR", Name: "Read other orders", Summary: "https://shop.example.com/api/orders/17", AssetIDs: []int64{4}, Location: place})
	again := place
	again.Target, again.Path = "SHOP.example.com:443", "/api/orders/42/"
	// A later task has other words, another database ID and another object.
	if got := Compute(Input{VulnClass: "Broken access control", Name: "Other title", Evidence: "see /health and GET /login?next=1", AssetIDs: []int64{99}, Location: again}); got == "" || got != first {
		t.Fatalf("fingerprint changed: %q and %q", first, got)
	}
	for name, change := range map[string]func(*Location){
		"weakness":  func(l *Location) { l.Weakness = "CWE-89" },
		"target":    func(l *Location) { l.Target = "shop.example.com:8443" },
		"method":    func(l *Location) { l.Method = "DELETE" },
		"path":      func(l *Location) { l.Path = "/api/invoices/17" },
		"parameter": func(l *Location) { l.Parameter = "owner" },
	} {
		other := place
		change(&other)
		if Compute(Input{Location: other}) == first {
			t.Errorf("a different %s has the same fingerprint", name)
		}
	}
}

func TestUnclearLocationDoesNotIdentifyAFinding(t *testing.T) {
	// Two such findings on one host can be different weaknesses.
	in := Input{VulnClass: "XSS", Name: "First", Location: Location{Weakness: "CWE-79", Target: "example.com"}}
	if got := Compute(in); got != "" {
		t.Fatalf("a host alone gave the fingerprint %q", got)
	}
	other := in
	other.Name = "Second"
	if Fallback(in) == Fallback(other) {
		t.Fatal("two findings with different titles have the same fingerprint")
	}
	if Compute(Input{Location: Location{Weakness: "CWE-287", Target: "10.0.0.5:22"}}) == "" {
		t.Fatal("a service must identify a finding")
	}
}

func TestPathTemplate(t *testing.T) {
	for path, want := range map[string]string{
		"": "", "/": "", "/a/7/b": "/a/{id}/b", "/A/": "/a", "/v1/x?id=3": "/v1/x",
		"/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301": "/u/{id}", "/o/507f1f77bcf86cd799439011": "/o/{id}",
	} {
		if got := pathTemplate(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}

func TestLocationScan(t *testing.T) {
	var l Location
	if err := l.Scan([]byte(`{"weakness":"CWE-89"}`)); err != nil || l.Weakness != "CWE-89" {
		t.Fatalf("%+v %v", l, err)
	}
	if err := l.Scan(nil); err != nil || l.Weakness != "" {
		t.Fatalf("%+v %v", l, err)
	}
	if l.Scan(7) == nil || l.Scan("{") == nil {
		t.Fatal("accepted a column that is not JSON")
	}
}
