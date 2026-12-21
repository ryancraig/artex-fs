package alerts

import (
	"fmt"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// This file renders email HTML with inline styles for wide mail-client support.

// htmlSeverityColor returns the hex accent color for a severity.
func htmlSeverityColor(severity string) string {
	var color string
	switch severity {
	case "critical":
		color = "#d32029"
	case "high":
		color = "#e8830c"
	case "medium":
		color = "#d4b106"
	case "low":
		color = "#1677ff"
	default:
		color = "#8c8c8c"
	}
	assert.That(strings.HasPrefix(color, "#"), "HTML severity color must be a hex color")
	assert.That(len(color) == 7, "HTML severity color must have 7 characters")
	return color
}

// htmlTitle returns the email subject text.
func htmlTitle(m Message) string {
	title := markdownTitle(m)
	assert.That(title != "", "email subject title must not be empty")
	assert.That(!strings.ContainsAny(title, "\r\n"), "email subject title must stay on one line")
	return title
}

// htmlBody renders the email body HTML and caps output at maxRunes when positive.
func htmlBody(m Message, maxRunes int) string {
	var b strings.Builder
	b.WriteString(`<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;font-size:14px;color:#262626;line-height:1.6;">`)
	if m.Batch {
		b.WriteString(htmlBatchIntro(m))
		for _, it := range m.Items {
			b.WriteString(htmlItem(it, false))
		}
	} else if len(m.Items) > 0 {
		b.WriteString(htmlItem(m.Items[0], true))
	}
	if m.HomeURL != "" {
		fmt.Fprintf(&b, `<p style="margin:16px 0 0;"><a href="%s" style="color:#1677ff;">View all in the platform</a></p>`, htmlEscapeAttr(m.HomeURL))
	}
	b.WriteString(`</div>`)
	out := TruncateHTML(b.String(), maxRunes)
	assert.That(out != "", "HTML body must not be empty")
	assert.That(maxRunes <= 0 || len([]rune(out)) <= maxRunes, "HTML body must respect maxRunes")
	return out
}

// htmlBatchIntro renders the digest heading and severity summary counts.
func htmlBatchIntro(m Message) string {
	assert.That(m.Batch, "htmlBatchIntro requires a batch message")
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, `<h2 style="font-size:16px;margin:0 0 4px;">New findings in the last %d minutes: %d</h2>`, m.WindowMinutes, len(m.Items))
	} else {
		fmt.Fprintf(&b, `<h2 style="font-size:16px;margin:0 0 4px;">New findings: %d</h2>`, len(m.Items))
	}
	counts := map[string]int{}
	for _, it := range m.Items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf(`<span style="color:%s;font-weight:600;">%s %d</span>`,
				htmlSeverityColor(sev), htmlEscape(SeverityLabel(sev)), n))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, `<p style="margin:0 0 12px;">%s</p>`, strings.Join(parts, " &middot; "))
	}
	out := b.String()
	assert.That(out != "", "HTML batch intro must not be empty")
	return out
}

// htmlItem renders one finding as a full card or a compact digest row.
func htmlItem(it Item, full bool) string {
	color := htmlSeverityColor(it.Severity)
	var b strings.Builder
	if full {
		fmt.Fprintf(&b, `<div style="border-left:4px solid %s;padding:8px 0 8px 12px;margin-bottom:12px;">`, color)
	} else {
		fmt.Fprintf(&b, `<div style="border-left:3px solid %s;padding:4px 0 4px 10px;margin-bottom:8px;">`, color)
	}
	fmt.Fprintf(&b, `<div style="font-weight:600;">%s &middot; %s</div>`,
		htmlEscape(SeverityLabel(it.Severity)), htmlEscape(it.Title()))

	if !full {
		writeCompactHTMLItem(&b, it)
	} else {
		writeFullHTMLItem(&b, it)
	}
	b.WriteString(`</div>`)
	out := b.String()
	assert.That(out != "", "rendered HTML item must not be empty")
	return out
}

func writeCompactHTMLItem(b *strings.Builder, it Item) {
	assert.That(b != nil, "compact HTML builder must not be nil")
	var extras []string
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		extras = append(extras, htmlEscape(a))
	}
	if it.Summary != "" {
		extras = append(extras, htmlEscape(OneLine(it.Summary, 60)))
	}
	if len(extras) > 0 {
		fmt.Fprintf(b, `<div style="color:#595959;font-size:13px;">%s</div>`, strings.Join(extras, " &middot; "))
	}
	assert.That(b.Len() > 0, "HTML builder must retain content")
}

func writeFullHTMLItem(b *strings.Builder, it Item) {
	assert.That(b != nil, "full HTML builder must not be nil")
	if it.IsStatusChange() {
		fmt.Fprintf(b, `<div><b>Status change</b>: %s → %s</div>`,
			htmlEscape(StatusLabel(it.FromStatus)), htmlEscape(StatusLabel(it.ToStatus)))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, `<div><b>Type</b>: %s</div>`, htmlEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, `<div><b>Assets</b>: %s</div>`, htmlEscape(a))
	}
	if s := OneLine(it.Summary, maxSummaryRunes); s != "" {
		fmt.Fprintf(b, `<div><b>Summary</b>: %s</div>`, htmlEscape(s))
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, `<div style="margin-top:6px;"><a href="%s" style="color:#1677ff;">View details</a></div>`, htmlEscapeAttr(it.DetailURL))
	}
	assert.That(b.Len() > 0, "HTML builder must retain content")
}

// htmlEscape escapes &, <, and > in untrusted HTML text.
func htmlEscape(s string) string {
	origLen := len(s)
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	assert.That(!strings.ContainsAny(s, "<>"), "escaped HTML text must not contain angle brackets")
	assert.That(len(s) >= origLen, "escaped HTML text must not shrink")
	return s
}

// htmlEscapeAttr escapes HTML text plus double quotes for attribute values.
func htmlEscapeAttr(s string) string {
	s = htmlEscape(s)
	s = strings.ReplaceAll(s, "\"", "&quot;")
	assert.That(!strings.Contains(s, "\""), "escaped HTML attribute must not contain raw double quotes")
	assert.That(!strings.ContainsAny(s, "<>"), "escaped HTML attribute must not contain angle brackets")
	return s
}
