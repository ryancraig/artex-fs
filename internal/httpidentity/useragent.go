// Package httpidentity defines the explicit identity for outbound HTTP requests.
package httpidentity

import (
	"crypto/rand"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	userAgentPoolSize = 20

	envUserAgent = "LANTERN_HTTP_USER_AGENT"
	envMode      = "LANTERN_HTTP_USER_AGENT_MODE"

	// EnvVersion gives the build version to this package and to child scripts.
	EnvVersion = "LANTERN_VERSION"

	// ModeLantern sends the Lantern identity. It is the default mode.
	ModeLantern = "lantern"
	// ModeBrowserPool sends a random value from the browser pool.
	ModeBrowserPool = "browser-pool"
	// ModeCustom sends the value of LANTERN_HTTP_USER_AGENT.
	ModeCustom = "custom"
)

func userAgentPool() [userAgentPoolSize]string {
	pool := [userAgentPoolSize]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0",
		"Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15",
	}
	assert.That(len(pool) == userAgentPoolSize, "user agent pool size mismatch")
	assert.That(pool[0] != "", "default user agent must not be empty")
	return pool
}

// Mode returns the active identity mode.
func Mode() string {
	if configured() != "" {
		return ModeCustom
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv(envMode)), ModeBrowserPool) {
		return ModeBrowserPool
	}
	return ModeLantern
}

// UserAgent returns the configured value, a pool value or the Lantern identity.
func UserAgent() string {
	if value := configured(); value != "" {
		return value
	}
	if Mode() == ModeBrowserPool {
		out := randomUserAgent(rand.Reader)
		assert.That(out != "", "random user agent must not be empty")
		return out
	}
	return Default()
}

// Default returns the identity that tells a target owner who sends the request.
func Default() string {
	version := strings.TrimSpace(os.Getenv(EnvVersion))
	if version == "" || strings.Contains(version, " ") || !printable(version) {
		version = "dev"
	}
	return "Lantern/" + version + " (authorized security test)"
}

// configured returns the operator value, or an empty string when it is not valid.
func configured() string {
	value := strings.Trim(os.Getenv(envUserAgent), " ")
	if !printable(value) {
		return ""
	}
	return value
}

func printable(value string) bool {
	for _, c := range value {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func randomUserAgent(source io.Reader) string {
	assert.That(source != nil, "entropy source must not be nil")
	pool := userAgentPool()
	index, err := rand.Int(source, big.NewInt(int64(len(pool))))
	if err != nil {
		return pool[0]
	}
	idx := index.Int64()
	assert.That(idx >= 0 && idx < int64(len(pool)), "user agent index out of range")
	return pool[idx]
}

// Apply sets the User-Agent header on req.
func Apply(req *http.Request) {
	assert.That(req != nil && req.Header != nil, "request and header map must not be nil")
	ua := UserAgent()
	req.Header.Set("User-Agent", ua)
	assert.That(req.Header.Get("User-Agent") == ua, "request User-Agent must match selected value")
}
