package db

import "testing"

func TestRootDomainOrSelf(t *testing.T) {
	for in, want := range map[string]string{
		"":                  "",
		"example.com":       "example.com",
		"api.example.com":   "example.com",
		"a.b.example.co.uk": "example.co.uk",
		"API.Example.com.":  "example.com",
		"localhost":         "localhost",
		"192.0.2.10":        "192.0.2.10",
	} {
		if got := rootDomainOrSelf(in); got != want {
			t.Errorf("rootDomainOrSelf(%q) = %q, want %q", in, got, want)
		}
	}
}
