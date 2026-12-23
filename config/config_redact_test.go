package config

import (
	"strings"
	"testing"
)

func TestRedactMasksSecretsAcrossFormats(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		in     string
		secret string
	}{
		{"url userinfo", "postgres://lantern:SuperSecret99@127.0.0.1:5432/lantern?sslmode=disable", "SuperSecret99"},
		{"query params", "postgres://lantern@127.0.0.1:5432/lantern?password=QueryPass1&token=Tok2&api_key=Key3", "QueryPass1"},
		{"query token", "https://api.example.com/v1?api_key=SkSecretKey&ok=1", "SkSecretKey"},
		{"libpq keyword", "host=127.0.0.1 user=lantern password='My Secret Pass' dbname=lantern", "My Secret Pass"},
		{"malformed query fail closed", "postgres://lantern@127.0.0.1/lantern?password=RawSecret&bad=%ZZ", "RawSecret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("Redact(%q) leaked secret %q in %q", tc.in, tc.secret, got)
			}
		})
	}
}
