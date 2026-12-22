// Package db provides the PostgreSQL data layer for Lantern.
// It opens the connection pool, applies the schema, and seeds default records.
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // Register the pgx database/sql driver.

	"github.com/infrashift/lantern/config"
	"github.com/infrashift/lantern/internal/assert"
)

//go:embed schema.sql
var schemaSQL string // semscope: allow(NASA-P10-06) go:embed requires a package variable

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns caps the pool size below PostgreSQL defaults so excess queries
// queue rather than fail under load.
const maxOpenConns = 32

func schemaDeadlockRetryDelays() []time.Duration {
	delays := []time.Duration{
		100 * time.Millisecond,
		250 * time.Millisecond,
		500 * time.Millisecond,
		time.Second,
	}
	assert.That(len(delays) == 4, "schema deadlock retry schedule must have 4 entries")
	return delays
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type schemaSleeper interface {
	Sleep(time.Duration)
}

type realSleeper struct{}

func (realSleeper) Sleep(d time.Duration) {
	assert.That(d >= 0, "sleep duration must be non-negative")
	time.Sleep(d)
}

type schemaConnAction interface {
	Run(conn *sql.Conn) error
}

type openInitAction struct {
	db *DB
}

func (a openInitAction) Run(conn *sql.Conn) error {
	assert.That(a.db != nil, "open init DB must not be nil")
	assert.That(conn != nil, "schema connection must not be nil")
	if err := applySchemaWithRetry(context.Background(), conn, realSleeper{}); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	if err := a.db.seedBuiltins(); err != nil {
		return fmt.Errorf("seed builtins: %w", err)
	}
	return nil
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	matched := errors.As(err, &pgErr) && pgErr.Code == "40P01"
	assert.That(!matched || err != nil, "deadlock match requires non-nil error")
	return matched
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleeper schemaSleeper) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(execer != nil, "execer must not be nil")
	assert.That(sleeper != nil, "sleeper must not be nil")
	delays := schemaDeadlockRetryDelays()
	for attempt := 0; attempt <= len(delays); attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(delays) {
				return err
			}
			sleeper.Sleep(delays[attempt])
			continue
		}
		return nil
	}
	return errors.New("schema deadlock retries exhausted")
}

// withSchemaMigrationLock pins the session-level advisory lock to one connection.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action schemaConnAction) (err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(sqlDB != nil, "sqlDB must not be nil")
	assert.That(action != nil, "action must not be nil")
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer closeConn(conn)
	if _, lockErr := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); lockErr != nil {
		return fmt.Errorf("advisory lock: %w", lockErr)
	}
	defer func() {
		unlockCtx := context.WithoutCancel(ctx)
		if _, unlockErr := conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action.Run(conn)
}

// coordinateWithSchemaMigration synchronizes archive transactions with startup DDL.
func coordinateWithSchemaMigration(ctx context.Context, tx *sql.Tx) error {
	assert.That(tx != nil, "transaction must not be nil")
	if _, err := execTx(ctx, tx, `SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	assert.That(tx != nil, "transaction remained non-nil")
	return nil
}

// DSN resolves the PostgreSQL connection string and its source.
func DSN() (dsn, source string, err error) {
	dsn, source, err = config.PostgresDSN()
	assert.That(err != nil || dsn != "", "resolved DSN must not be empty on success")
	return dsn, source, err
}

// DB wraps the shared *sql.DB connection pool.
type DB struct {
	*sql.DB
	reqCtx                 context.Context
	interceptExactCountCap int
}

// Wrap returns a DB that uses an open pool and ctx for its queries.
// Wrap does not migrate the schema. Use Open for the PostgreSQL store.
func Wrap(ctx context.Context, sqlDB *sql.DB) *DB {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(sqlDB != nil, "underlying sql.DB must not be nil")
	return &DB{DB: sqlDB, reqCtx: ctx, interceptExactCountCap: defaultInterceptExactCountCap}
}

// WithContext returns a shallow DB view bound to ctx so callers can cancel queries.
func (d *DB) WithContext(ctx context.Context) *DB {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	copied := *d
	copied.reqCtx = ctx
	return &copied
}

// ensureDatabase creates the target database when absent on the server.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil
	}
	defer closeSQLDB(admin)
	ctx := context.Background()
	if pingErr := admin.PingContext(ctx); pingErr != nil {
		return nil
	}
	var exists bool
	if scanErr := admin.QueryRowContext(ctx, `SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists); scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return fmt.Errorf("check database %q: %w", dbName, scanErr)
	}
	if !exists {
		if _, execErr := admin.ExecContext(ctx, `CREATE DATABASE "`+dbName+`"`); execErr != nil {
			return fmt.Errorf("create database %q: %w", dbName, execErr)
		}
	}
	assert.That(dbName != "", "target database name must not be empty")
	return nil
}

// Open connects to PostgreSQL, applies the schema, and seeds default records.
func Open(dsn string) (*DB, error) {
	assert.That(dsn != "", "PostgreSQL DSN must not be empty")
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if pingErr := sqlDB.PingContext(context.Background()); pingErr != nil {
		closeSQLDB(sqlDB)
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), pingErr)
	}
	d := &DB{
		DB:                     sqlDB,
		reqCtx:                 context.Background(),
		interceptExactCountCap: defaultInterceptExactCountCap,
	}
	if lockErr := withSchemaMigrationLock(context.Background(), sqlDB, openInitAction{db: d}); lockErr != nil {
		closeSQLDB(sqlDB)
		return nil, lockErr
	}
	assert.That(d.DB != nil, "opened DB must hold active sql.DB")
	return d, nil
}

type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool
	runSeconds            *int
}

type promptVar struct{ name, desc, example, source string }

func intp(v int) *int {
	out := &v
	assert.That(*out == v, "pointer value must match input")
	return out
}

func builtinAgentDefs() []builtinAgent {
	agents := []builtinAgent{
		{"goals", "Goal Decomposition", "goals", "Breaks the pentest task goal down into several independent, verifiable sub-goals.", []promptVar{
			{"EngagementDescription", "Task description (test target / background)", "Test the example.com site", "exploration"},
		}, false, nil},
		{"planner", "Planner", "planner", "Reads the situation, judges the goals, and adds exploration intents only when there is a genuinely uncovered new direction (one planning loop per task).", []promptVar{
			{"Goal", "Overall task goal", "Gain administrator access to example.com", "exploration"},
			{"AssetSummary", "Asset count / type distribution summary (optional)", "domain:3 ip:5 site:2", "distilled"},
		}, false, nil},
		{"mainagent", "Main", "main", "Human-machine interface: observes progress and turns the human's intentions into hints or high-priority intents.", []promptVar{
			{"Goal", "Current task goal", "Gain administrator access to example.com", "exploration"},
			{"AssetSummary", "Opening situation summary (optional)", "domain:3 ip:5", "distilled"},
			{"FindingsSummary", "Confirmed findings summary (optional)", "high:1 medium:2", "distilled"},
		}, false, nil},
		{"worker", "Worker", "worker", "Claims one intent, executes it, writes the discovered facts/findings back to the knowledge graph, then stops.", []promptVar{
			{"ProxyAddr", "Recording proxy address (drives the if/else wording)", "127.0.0.1:8080", "runtime"},
			{"WorkerName", "Worker self-identifier (optional)", "worker-1", "runtime"},
		}, false, nil},
		{"auto", "Auto", "assistant", "Platform operations assistant: uses tools to manage tasks (create / view / pause / give hints) and assets, and can create/modify skills, custom tools, and MCPs.", nil, false, nil},
		{"asset_mapper", "Asset Mapper", "assistant", "Asset mapping assistant: summarizes the relationships between public, perimeter and internal assets and explains inbound paths from real asset data, without inferring connections out of thin air.", nil, false, nil},
		{"pentest", "Pentest", "assistant", "Solo pentest agent: a single agent walks the whole chain from recon → finding the attack surface → deep exploitation → verification → wrap-up, planning, executing and adversarially verifying on its own.", nil, true, intp(0)},
	}
	assert.That(len(agents) == 7, "builtin agent catalog must define 7 agents")
	return agents
}

func (d *DB) seedBuiltins() error {
	assert.That(d != nil, "DB must not be nil")
	if err := d.seedBuiltinAgents(); err != nil {
		return err
	}
	if err := d.seedBrowserMCP(); err != nil {
		return err
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	assert.That(d.DB != nil, "DB must stay valid after builtin seeding")
	return nil
}

func (d *DB) seedBuiltinAgents() error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	for _, a := range builtinAgentDefs() {
		var agentID int64
		err := d.queryRowBG(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, execErr := d.execBG(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); execErr != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, execErr)
			}
		}
	}
	if _, err := d.execBG(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	v, _, err := d.GetSetting("interactive_shell_default_v1")
	if err != nil {
		return fmt.Errorf("read interactive_shell_default_v1: %w", err)
	}
	if v != "true" {
		if _, execErr := d.execBG(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); execErr != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", execErr)
		}
		if setErr := d.SetSetting("interactive_shell_default_v1", "true"); setErr != nil {
			return fmt.Errorf("mark interactive_shell_default_v1: %w", setErr)
		}
	}
	return nil
}

func (d *DB) seedBrowserMCP() error {
	assert.That(d != nil, "DB must not be nil")
	if _, err := d.execBG(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'playwright-mcp', $1, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		`["--headless","--no-sandbox"]`); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	if _, err := d.execBG(`
UPDATE mcp_servers
SET command='playwright-mcp', args='["--headless","--no-sandbox"]'::jsonb
WHERE name='browser' AND command='npx'
  AND args='["@playwright/mcp","--headless"]'::jsonb`); err != nil {
		return fmt.Errorf("migrate browser mcp: %w", err)
	}
	if _, err := d.execBG(`
UPDATE mcp_servers
SET command='playwright-mcp', args='["--browser","chromium","--headless","--no-sandbox","--ignore-https-errors","--isolated"]'::jsonb
WHERE name='browser' AND command='npx'
  AND args='["@playwright/mcp","--browser","chromium","--headless","--no-sandbox","--ignore-https-errors","--isolated"]'::jsonb`); err != nil {
		return fmt.Errorf("migrate browser mcp: %w", err)
	}
	assert.That(d.DB != nil, "DB must stay valid after browser MCP seed")
	return nil
}

type assetInterceptSeedRule struct {
	kind    string
	pattern string
	note    string
}

func defaultAssetInterceptRuleDefs() []assetInterceptSeedRule {
	rules := []assetInterceptSeedRule{
		{"fuzzy_domain", ".gov", "[Built-in] Government sites (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[Built-in] Government sites (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[Built-in] Education sites (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[Built-in] Education sites (.edu.cn)"},
	}
	assert.That(len(rules) == 4, "default asset intercept rules must have 4 entries")
	return rules
}

func (d *DB) seedDefaultAssetInterceptRules() error {
	assert.That(d != nil, "DB must not be nil")
	v, _, err := d.GetSetting("asset_intercept_default_rules_v1")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	for _, r := range defaultAssetInterceptRuleDefs() {
		if _, execErr := d.execBG(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); execErr != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, execErr)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

func builtinSkillVisibilityMap() map[string][]string {
	m := map[string][]string{
		"api-recon": {"auto", "pentest", "worker"},
	}
	assert.That(len(m) > 0, "builtin skill visibility map must not be empty")
	return m
}

func (d *DB) seedBuiltinSkillVisibility() error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	for skillName, agentKeys := range builtinSkillVisibilityMap() {
		for _, key := range agentKeys {
			if _, err := d.execBG(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

type interceptSeedRule struct {
	name     string
	target   string
	typ      string
	pattern  string
	action   string
	message  string
	priority int
}

func defaultInterceptRulesV1() []interceptSeedRule {
	rules := append(defaultDestructiveSystemRules(), defaultDestructiveDBRules()...)
	rules = append(rules, defaultDestructiveHTTPRules()...)
	assert.That(len(rules) == 17, "v1 intercept rules must have 17 entries")
	return rules
}

func defaultDestructiveSystemRules() []interceptSeedRule {
	rules := []interceptSeedRule{
		{
			name: "[Built-in] Recursive force delete rm -rf", target: "tool_input", typ: "regex",
			pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
			action:   "deny",
			message:  "Recursive force delete (rm -rf / rm --recursive) is prohibited; it may permanently damage the system or the target environment",
			priority: 100,
		},
		{
			name: "[Built-in] Delete critical system directories", target: "tool_input", typ: "regex",
			pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
			action:   "deny",
			message:  "Deleting critical system paths is prohibited",
			priority: 100,
		},
		{
			name: "[Built-in] Disk format mkfs", target: "tool_input", typ: "regex",
			pattern: `\bmkfs\b`, action: "deny",
			message: "Formatting disks (mkfs) is prohibited", priority: 100,
		},
		{
			name: "[Built-in] Overwrite disk device dd", target: "tool_input", typ: "regex",
			pattern: `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`, action: "deny",
			message: "Overwriting disk devices with dd is prohibited", priority: 100,
		},
		{
			name: "[Built-in] Fork bomb", target: "tool_input", typ: "regex",
			pattern: `:\(\)\s*\{[^}]*:\|:`, action: "deny",
			message: "Running a fork bomb is prohibited", priority: 100,
		},
		{
			name: "[Built-in] Shutdown / reboot", target: "tool_input", typ: "regex",
			pattern: `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`, action: "deny",
			message: "Running shutdown or reboot commands is prohibited", priority: 100,
		},
		{
			name: "[Built-in] Kill all processes", target: "tool_input", typ: "regex",
			pattern: `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`, action: "deny",
			message: "kill -9 -1 and killall -9 (killing all processes) are prohibited", priority: 100,
		},
		{
			name: "[Built-in] Disk erase shred / wipe", target: "tool_input", typ: "regex",
			pattern: `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`, action: "deny",
			message: "Erasing disk devices with shred/wipe is prohibited", priority: 100,
		},
		{
			name: "[Built-in] Flush firewall rules", target: "tool_input", typ: "regex",
			pattern: `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`, action: "deny",
			message: "Flushing firewall rules (iptables -F / nft flush) is prohibited", priority: 100,
		},
	}
	assert.That(len(rules) == 9, "system destructive rules must have 9 entries")
	return rules
}

func defaultDestructiveDBRules() []interceptSeedRule {
	rules := []interceptSeedRule{
		{
			name: "[Built-in] SQL DROP DATABASE / TABLE / SCHEMA", target: "tool_input", typ: "regex",
			pattern: `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`, action: "deny",
			message: "DROP operations are prohibited; they may irreversibly destroy database objects", priority: 90,
		},
		{
			name: "[Built-in] SQL TRUNCATE", target: "tool_input", typ: "regex",
			pattern: `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`, action: "deny",
			message: "TRUNCATE is prohibited; it may wipe all data in a table", priority: 90,
		},
		{
			name: "[Built-in] MongoDB drop / dropDatabase", target: "tool_input", typ: "regex",
			pattern: `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`, action: "deny",
			message: "MongoDB drop operations are prohibited", priority: 90,
		},
		{
			name: "[Built-in] Redis FLUSHALL / FLUSHDB", target: "tool_input", typ: "regex",
			pattern: `(?i)\b(?:FLUSHALL|FLUSHDB)\b`, action: "deny",
			message: "Redis FLUSHALL / FLUSHDB is prohibited; it may wipe all cached data", priority: 90,
		},
	}
	assert.That(len(rules) == 4, "database destructive rules must have 4 entries")
	return rules
}

func defaultDestructiveHTTPRules() []interceptSeedRule {
	rules := []interceptSeedRule{
		{
			name: "[Built-in] curl / wget DELETE request", target: "tool_input", typ: "regex",
			pattern: `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`, action: "deny",
			message: "Sending HTTP DELETE requests via curl/wget is prohibited; it may delete data on the target system", priority: 80,
		},
		{
			name: "[Built-in] Python HTTP client DELETE (requests/httpx/aiohttp)", target: "tool_input", typ: "regex",
			pattern: `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`, action: "deny",
			message: "Sending DELETE requests with a Python HTTP client is prohibited", priority: 80,
		},
		{
			name: "[Built-in] HTTP DELETE method declared in a script (JS/generic)", target: "tool_input", typ: "regex",
			pattern: `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`, action: "deny",
			message: "Declaring and sending HTTP DELETE requests in a script is prohibited", priority: 80,
		},
		{
			name: "[Built-in] Bulk clear / purge endpoint paths", target: "tool_input", typ: "regex",
			pattern: `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`, action: "deny",
			message: "Calling bulk clear or destroy endpoints (/clear /wipe /flush /purge, etc.) is prohibited", priority: 80,
		},
	}
	assert.That(len(rules) == 4, "HTTP destructive rules must have 4 entries")
	return rules
}

func (d *DB) seedDefaultInterceptRules() error {
	assert.That(d != nil, "DB must not be nil")
	v, _, err := d.GetSetting("intercept_default_rules_v1")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	for _, r := range defaultInterceptRulesV1() {
		if _, execErr := d.execBG(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); execErr != nil {
			return fmt.Errorf("rule %q: %w", r.name, execErr)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

type interceptSeedRuleV2 struct {
	name     string
	pattern  string
	action   string
	message  string
	enabled  bool
	priority int
}

func defaultInterceptRulesV2Defs() []interceptSeedRuleV2 {
	rules := []interceptSeedRuleV2{
		{
			name:     "[Built-in] Destructive system commands",
			pattern:  `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
			action:   "deny",
			message:  "Destructive command denied (rm -rf / / mkfs / dd / fork bomb / shutdown or reboot / overwriting a disk device)",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[Built-in] Data exfiltration pipe",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "Suspected data exfiltration pipe denied (command output sent out via curl/wget/nc)",
			enabled:  false,
			priority: 80,
		},
	}
	assert.That(len(rules) == 2, "v2 intercept rules must have 2 entries")
	return rules
}

func (d *DB) seedDefaultInterceptRulesV2() error {
	assert.That(d != nil, "DB must not be nil")
	v, _, err := d.GetSetting("intercept_default_rules_v2")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	for _, r := range defaultInterceptRulesV2Defs() {
		if _, execErr := d.execBG(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); execErr != nil {
			return fmt.Errorf("rule %q: %w", r.name, execErr)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

const (
	deleteEndpointRuleName    = "[Built-in] Delete endpoint paths"
	deleteEndpointRuleMessage = "Calling delete endpoints (/delete /remove /unlink /erase, etc.) is prohibited regardless of the HTTP method -- most applications' delete endpoints can be triggered with GET/POST and will really delete target data all the same"
)

func (d *DB) seedDefaultInterceptRulesV3() error {
	assert.That(d != nil, "DB must not be nil")
	v, _, err := d.GetSetting("intercept_default_rules_v3")
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	const name = deleteEndpointRuleName
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if _, execErr := d.execBG(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		deleteEndpointRuleMessage,
	); execErr != nil {
		return fmt.Errorf("rule %q: %w", name, execErr)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}
