package alerts

import (
	"fmt"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// This file renders Markdown messages for DingTalk and WeCom channels.

// maxAssetsShown caps asset names shown per finding to keep messages concise.
const maxAssetsShown = 3

// maxSummaryRunes caps finding summary length in IM alerts.
const maxSummaryRunes = 120

// markdownReservedBytes reserves space for the digest header and footer during item pack checks.
const markdownReservedBytes = 320

type markdownItemPacker struct{}

func (markdownItemPacker) Size(s string) int {
	n := len(s)
	assert.That(n == len(s), "markdown packer size must equal byte length")
	assert.That(n >= 0, "markdown packer size must be non-negative")
	return n
}

func (markdownItemPacker) Render(it Item, idx int) string {
	assert.That(idx >= 0, "markdown packer index must be non-negative")
	var b strings.Builder
	writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
	out := b.String()
	assert.That(out != "", "rendered markdown digest item must not be empty")
	return out
}

// markdownEscape escapes Markdown syntax characters in untrusted text.
// It escapes backslashes first so later replacements stay intact.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	out := replacer.Replace(s)
	assert.That(len(out) >= len(s), "escaped markdown must be at least as long as input")
	assert.That(s == "" || out != "", "non-empty markdown input must stay non-empty")
	return out
}

// markdownText folds untrusted text into one line and escapes Markdown syntax.
func markdownText(s string, maxRunes int) string {
	out := markdownEscape(OneLine(s, maxRunes))
	assert.That(!strings.ContainsAny(out, "\r\n"), "markdownText must stay on one line")
	assert.That(maxRunes <= 0 || len(OneLine(s, maxRunes)) <= len(out), "escaped markdown text must not shrink")
	return out
}

// markdownTitle returns an unescaped title shared by Markdown, HTML, Feishu, and JSON adapters.
// Each adapter applies its own output escape rules.
func markdownTitle(m Message) string {
	var title string
	switch {
	case m.Batch:
		title = fmt.Sprintf("Findings digest · %d total", len(m.Items))
	case len(m.Items) == 0:
		title = "Finding notification"
	default:
		it := m.Items[0]
		title = fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
	}
	assert.That(title != "", "message title must not be empty")
	return title
}

// markdownBody renders Markdown text within maxBytes and returns the count of packed items.
// Values with maxBytes <= 0 impose no limit.
func markdownBody(m Message, maxBytes int) (body string, kept int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		body = TruncateBytes(b.String(), maxBytes)
		assert.That(maxBytes <= 0 || len(body) <= maxBytes, "single markdown body must respect maxBytes")
		return body, 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all in the platform](%s)\n", m.HomeURL)
	}
	kept = packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, markdownItemPacker{})
	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	body = TruncateBytes(b.String(), maxBytes)
	assert.That(kept >= 0 && kept <= len(m.Items), "markdown kept count must stay within item count")
	assert.That(maxBytes <= 0 || len(body) <= maxBytes, "batch markdown body must respect maxBytes")
	return body, kept
}

// markdownBatchIntro renders the digest header, remainder note, and severity counts.
func markdownBatchIntro(m Message, items []Item, total int) string {
	assert.That(total >= len(items), "batch total must be at least kept item count")
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**New findings in the last %d minutes: %d**", m.WindowMinutes, total)
	} else {
		fmt.Fprintf(&b, "**New findings: %d**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, " (this message shows the first %d; the remaining %d will continue in the next message)", len(items), extra)
	}
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	out := b.String()
	assert.That(out != "", "markdown batch intro must not be empty")
	return out
}

// writeItem writes one finding entry in full single-alert form or compact digest form.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	assert.That(b != nil, "markdown item builder must not be nil")
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		assert.That(b.Len() > 0, "compact markdown item must write content")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status change**: %s → %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Assets**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Summary**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
	assert.That(b.Len() > 0, "full markdown item must write content")
}
