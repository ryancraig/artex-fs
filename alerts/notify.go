// Package alerts sends findings through IM, webhook, and email targets.
//
// This leaf package depends only on the standard library and internal/assert.
// Callers pass channel config as map[string]any and content as a Message.
// Each Channel adapter stays stateless and handles concurrent sends safely.
package alerts

import (
	"github.com/infrashift/lantern/internal/assert"
)

// Channel kind identifiers match notification_channels.kind.
const (
	KindDingTalk = "dingtalk" // DingTalk custom bot
	KindFeishu   = "feishu"   // Feishu (incl. Lark) custom bot
	KindWeCom    = "wecom"    // WeCom group bot
	KindWebhook  = "webhook"  // Generic webhook with custom method, headers, and JSON template
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP email
)

// Event kinds match notification_events.kind.
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

// InitKind is the default channel kind for empty config.
const InitKind = KindDingTalk

// SeverityRank returns the ordinal of a severity, or 0 for unknown severities.
func SeverityRank(severity string) int {
	var rank int
	switch severity {
	case "low":
		rank = 1
	case "medium":
		rank = 2
	case "high":
		rank = 3
	case "critical":
		rank = 4
	default:
		rank = 0
	}
	assert.That(rank >= 0 && rank <= 4, "severity rank must be in 0..4")
	assert.That(rank > 0 || severity != "critical", "critical severity must have positive rank")
	return rank
}

// SeverityLabel returns the severity name with an emoji for titles and headers.
// Unknown severities return unchanged.
func SeverityLabel(severity string) string {
	var label string
	switch severity {
	case "critical":
		label = "🔴 Critical"
	case "high":
		label = "🟠 High"
	case "medium":
		label = "🟡 Medium"
	case "low":
		label = "🔵 Low"
	default:
		label = severity
	}
	assert.That(severity == "" || label != "", "non-empty severity must return non-empty label")
	assert.That(severity != "critical" || label != severity, "critical severity must map to emoji label")
	return label
}

// StatusLabel turns a triage status into a readable label for status-change messages.
func StatusLabel(status string) string {
	var label string
	switch status {
	case "pending":
		label = "Pending"
	case "in_progress":
		label = "In progress"
	case "confirmed":
		label = "Confirmed"
	case "resolved":
		label = "Resolved"
	case "fixed":
		label = "Fixed"
	case "false_positive":
		label = "False positive"
	case "ignored":
		label = "Ignored"
	case "duplicate":
		label = "Duplicate"
	case "risk_accepted":
		label = "Risk accepted"
	default:
		label = status
	}
	assert.That(status == "" || label != "", "non-empty status must return non-empty label")
	assert.That(status != "fixed" || label == "Fixed", "fixed status must map to Fixed")
	return label
}

// AtLeast reports whether severity meets minSeverity.
// An empty minSeverity allows every severity; unknown severities have rank 0.
func AtLeast(severity, minSeverity string) bool {
	if minSeverity == "" {
		return true
	}
	sevRank := SeverityRank(severity)
	minRank := SeverityRank(minSeverity)
	assert.That(sevRank >= 0, "severity rank must be non-negative")
	assert.That(minRank >= 0, "minimum severity rank must be non-negative")
	return sevRank >= minRank
}
