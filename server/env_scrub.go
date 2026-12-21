package server

import (
	"log"
	"net/url"
	"os"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// startupSecretEnvVars returns bootstrap variables that only the server reads at
// startup. The server unsets them so child shells and MCP tools cannot read host
// database or LLM secrets.
func startupSecretEnvVars() []string {
	keys := []string{
		"LANTERN_PG_DSN",
		"LANTERN_ADMIN_PASSWORD",
		"LANTERN_ADMIN_PASSWORD_FILE",
		"ANTHROPIC_API_KEY",
		"OPENAI_API_KEY",
		"GEMINI_API_KEY",
		"GOOGLE_API_KEY",
		"LANTERN_LLM_PROXY",
	}
	assert.That(len(keys) > 0, "startup secret env list must not be empty")
	return keys
}

// ScrubStartupSecrets removes bootstrap database, proxy, and LLM API key
// environment variables from the current process environment.
func ScrubStartupSecrets() {
	keys := startupSecretEnvVars()
	assert.That(len(keys) > 0, "startup secret keys must not be empty")
	for _, key := range keys {
		if err := os.Unsetenv(key); err != nil {
			log.Printf("[env] unset %s: %v", key, err)
		}
	}
	assert.That(len(keys) > 0, "startup secret scrub completed")
}

// savedKeyAllowedForEndpoint reports if a caller can reuse a stored LLM API key
// for the requested provider, base URL, and proxy. Empty request fields keep the
// saved value.
func savedKeyAllowedForEndpoint(savedProvider, savedBaseURL, savedProxy, reqProvider, reqBaseURL, reqProxy string) bool {
	if rp := normalizeLLMProviderKey(reqProvider); rp != "" && rp != normalizeLLMProviderKey(savedProvider) {
		return false
	}
	if rb := normalizeLLMBaseURLKey(reqBaseURL); rb != "" && rb != normalizeLLMBaseURLKey(savedBaseURL) {
		return false
	}
	if rpx := normalizeLLMProxyKey(reqProxy); rpx != "" && rpx != normalizeLLMProxyKey(savedProxy) {
		return false
	}
	return true
}

func normalizeLLMProxyKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return strings.TrimRight(u.String(), "/")
	}
	return s
}

func normalizeLLMProviderKey(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return ""
	}
	return p
}

func normalizeLLMBaseURLKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	for _, suffix := range []string{"/v1/messages", "/chat/completions", "/responses"} {
		s = strings.TrimRight(strings.TrimSuffix(s, suffix), "/")
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return strings.TrimRight(u.String(), "/")
	}
	return s
}
