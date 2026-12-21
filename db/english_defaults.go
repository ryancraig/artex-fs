package db

import (
	"fmt"

	"github.com/infrashift/lantern/internal/assert"
)

// legacyBuiltinPrefix matches persisted rule names from earlier builds.
const legacyBuiltinPrefix = "[内置]"

// hanPattern matches CJK ideographs in PostgreSQL regex queries.
const hanPattern = "[一-鿿]"

// LocalizeBuiltinRules updates legacy built-in intercept and asset rules to English.
func (d *DB) LocalizeBuiltinRules() error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	type text struct{ pattern, name, message string }
	var rules []text
	for _, r := range defaultInterceptRulesV1() {
		rules = append(rules, text{r.pattern, r.name, r.message})
	}
	for _, r := range defaultInterceptRulesV2Defs() {
		rules = append(rules, text{r.pattern, r.name, r.message})
	}
	rules = append(rules, text{deleteEndpointPathPattern, deleteEndpointRuleName, deleteEndpointRuleMessage})
	for _, r := range rules {
		if _, err := d.execBG(`
UPDATE intercept_rules
   SET name = $2,
       message = CASE WHEN message ~ $4 THEN $3 ELSE message END
 WHERE pattern = $1 AND left(name, char_length($5)) = $5`,
			r.pattern, r.name, r.message, hanPattern, legacyBuiltinPrefix); err != nil {
			return fmt.Errorf("localize intercept rule %q: %w", r.name, err)
		}
	}
	for _, r := range defaultAssetInterceptRuleDefs() {
		if _, err := d.execBG(`
UPDATE asset_intercept_rules
   SET note = $3
 WHERE kind = $1 AND pattern = $2 AND builtin AND left(note, char_length($4)) = $4`,
			r.kind, r.pattern, r.note, legacyBuiltinPrefix); err != nil {
			return fmt.Errorf("localize asset intercept rule %q: %w", r.pattern, err)
		}
	}
	assert.That(len(rules) > 0, "localization rule list must not be empty")
	return nil
}
