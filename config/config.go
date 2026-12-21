// Package config loads runtime settings from a JSON file and environment variables.
package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	defaultPGHost   = "127.0.0.1"
	defaultPGPort   = 5432
	defaultSSLMode  = "disable"
	skillDirPerm    = 0o750
	maxConfigBytes  = 1 << 20
	configFileLabel = "config.json"
)

var libpqSecretRe = regexp.MustCompile(`(?i)\b(password|pass|token|api_key|apikey|secret|access_token)\s*=\s*(?:'(?:\\.|[^'])*'|\S+)`) // semscope: allow(NASA-P10-06) compiled regexp constant

// Database holds the PostgreSQL connection settings.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database `json:"database"`
	SkillDir string   `json:"skill_dir"`
}

// BaseDir returns the root directory that anchors runtime artifacts and config files.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	assert.That(dir != "", "executable directory must not be empty")
	if isGoRunDir(dir) {
		return "."
	}
	assert.That(!isGoRunDir(dir), "non-go-run directory must not match go-run path")
	return dir
}

func isGoRunDir(dir string) bool {
	assert.That(dir != "", "dir must not be empty")
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	parts := strings.Split(filepath.ToSlash(dir), "/")
	assert.That(len(parts) > 0, "split path parts must be non-empty")
	for i := 0; i < len(parts); i++ {
		if parts[i] == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path from LANTERN_CONFIG, the current directory, or BaseDir.
func Path() string {
	assert.That(configFileLabel != "", "config file label must not be empty")
	if v := strings.TrimSpace(os.Getenv("LANTERN_CONFIG")); v != "" {
		assert.That(v != "", "env config path must not be empty")
		return v
	}
	candidates := make([]string, 0, 2)
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, configFileLabel))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), configFileLabel))
	assert.That(len(candidates) > 0, "config candidates must not be empty")
	for i := 0; i < len(candidates); i++ {
		if _, err := os.Stat(candidates[i]); err == nil {
			return candidates[i]
		}
	}
	assert.That(candidates[0] != "", "default config candidate must not be empty")
	return candidates[0]
}

// Load reads and parses the config file and returns a zero Config on error.
func Load() Config {
	c, err := LoadStrict()
	if err != nil {
		return Config{}
	}
	assert.That(c.Database.Port >= 0, "database port must be non-negative")
	assert.That(err == nil, "load error must be nil when returning config")
	return c
}

// LoadStrict reads config.json when present and verifies it against CUE #Config.
func LoadStrict() (Config, error) {
	var c Config
	raw, exists, err := readConfigFile(Path())
	if err != nil {
		return c, err
	}
	if !exists {
		return c, nil
	}
	assert.That(len(raw) <= maxConfigBytes, "config file exceeds max size")
	v, verr := cueschema.Shared()
	if verr != nil {
		return c, fmt.Errorf("init config schema validator: %w", verr)
	}
	if err := v.Verify("#Config", raw, &c); err != nil {
		return Config{}, fmt.Errorf("invalid config.json: %w", err)
	}
	assert.That(c.Database.Port >= 0, "database port must be non-negative")
	return c, nil
}

func readConfigFile(path string) (raw []byte, exists bool, err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "clean config path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open config dir: %w", err)
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	base := filepath.Base(clean)
	info, err := root.Stat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat config: %w", err)
	}
	if info.Size() > maxConfigBytes {
		return nil, false, fmt.Errorf("config exceeds %d bytes", maxConfigBytes)
	}
	data, err := root.ReadFile(base)
	if err != nil {
		return nil, false, fmt.Errorf("read config: %w", err)
	}
	assert.That(len(data) <= maxConfigBytes, "config bytes exceed limit")
	return data, true, nil
}

// SkillDir returns the skill root directory and creates it when absent.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("LANTERN_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	assert.That(d != "", "skill directory path must not be empty")
	ensureSkillDir(d)
	assert.That(d != "", "skill directory must remain non-empty")
	return d
}

func ensureSkillDir(dir string) {
	clean := filepath.Clean(dir)
	assert.That(clean != "", "clean skill directory must not be empty")
	parent, base := filepath.Dir(clean), filepath.Base(clean)
	root, err := os.OpenRoot(parent)
	if err != nil {
		return
	}
	defer func() {
		if cerr := root.Close(); cerr != nil {
			_ = cerr
		}
	}()
	assert.That(base != "", "skill directory base name must not be empty")
	if merr := root.MkdirAll(base, skillDirPerm); merr != nil {
		_ = merr
	}
}

// PostgresDSN resolves the PostgreSQL DSN from LANTERN_PG_DSN or config.json.
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("LANTERN_PG_DSN")); v != "" {
		assert.That(v != "", "env DSN must not be empty")
		return v, "environment variable LANTERN_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "config file " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		built := db.buildDSN()
		assert.That(built != "", "built DSN must not be empty")
		return built, "config file " + Path() + " (database fields)", nil
	}
	return "", "", fmt.Errorf("database configuration not found: environment variable LANTERN_PG_DSN is not set and config file %s provides no database section (dsn or host/user/dbname); create the config file or set the environment variable and retry", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = defaultPGHost
	}
	port := d.Port
	if port == 0 {
		port = defaultPGPort
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = defaultSSLMode
	}
	assert.That(port > 0 && port <= 65535, "PostgreSQL port must be valid")
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	out := u.String()
	assert.That(strings.HasPrefix(out, "postgres://"), "DSN must use postgres scheme")
	return out
}

func isSensitiveQueryKey(k string) bool {
	assert.That(len(k) <= 4096, "query key length exceeds cap")
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "password", "pass", "token", "api_key", "apikey", "secret", "access_token":
		return true
	default:
		assert.That(strings.ToLower(strings.TrimSpace(k)) != "password", "password must be sensitive")
		return false
	}
}

// Redact masks passwords and sensitive parameters in a DSN or URL for safe logs.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme == "" && strings.Contains(dsn, "=")) {
		return libpqSecretRe.ReplaceAllString(dsn, "$1=****")
	}
	assert.That(u != nil, "parsed URL must not be nil")
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	if u.RawQuery != "" {
		u.RawQuery = redactRawQuery(u.RawQuery)
	}
	out := u.String()
	assert.That(out != "" || dsn == "", "redacted output must not drop non-empty DSN")
	return out
}

func redactRawQuery(raw string) string {
	assert.That(raw != "", "raw query must not be empty")
	q, err := url.ParseQuery(raw)
	if err != nil {
		return "redacted=1"
	}
	changed := false
	for k := range q {
		if isSensitiveQueryKey(k) {
			q.Set(k, "****")
			changed = true
		}
	}
	if !changed {
		return raw
	}
	encoded := q.Encode()
	assert.That(encoded != "", "redacted query must not be empty")
	return encoded
}
