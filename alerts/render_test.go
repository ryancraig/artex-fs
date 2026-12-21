package alerts

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateBytesKeepsValidUTF8(t *testing.T) {
	// Test mixed CJK, Latin, and emoji strings across every byte boundary.
	inputs := []string{
		"中文测试内容",
		"混合 mixed 内容 content",
		"a中b文c测d试e",
		"🔴🟠🟡🔵", // 4-byte emoji
		strings.Repeat("漏洞", 100),
	}
	for _, in := range inputs {
		for limit := 1; limit <= len(in)+2; limit++ {
			got := TruncateBytes(in, limit)
			if !utf8.ValidString(got) {
				t.Fatalf("input %q max=%d: produced invalid UTF-8 %q", in, limit, got)
			}
			if len(got) > limit {
				t.Fatalf("input %q max=%d: result of %d bytes exceeds the limit", in, limit, len(got))
			}
			// Keep input unchanged when len(in) fits within limit.
			if len(in) <= limit && got != in {
				t.Fatalf("input %q max=%d: content altered although within the limit -> %q", in, limit, got)
			}
		}
	}
}

func TestTruncateBytesZeroMeansUnlimited(t *testing.T) {
	long := strings.Repeat("x", 10000)
	if got := TruncateBytes(long, 0); got != long {
		t.Fatal("max=0 should mean unlimited")
	}
	if got := TruncateBytes(long, -5); got != long {
		t.Fatal("max<0 should mean unlimited")
	}
}

func TestTruncateBytesEllipsisBudget(t *testing.T) {
	// Drop the ellipsis when limit is smaller than ellipsis byte length.
	got := TruncateBytes("abcdefgh", 1)
	if len(got) > 1 {
		t.Fatalf("with max=1 the result %q of length %d exceeds the limit", got, len(got))
	}
	// Include an ellipsis when limit exceeds ellipsis length.
	if got := TruncateBytes("abcdefgh", 5); !strings.HasSuffix(got, ellipsis) {
		t.Fatalf("expected an ellipsis, got %q", got)
	}
}

func TestTruncateRunesCountsCharactersNotBytes(t *testing.T) {
	// Telegram caps by rune count, so CJK text keeps more characters than byte caps.
	s := "一二三四五六七八九十"
	got := TruncateRunes(s, 5)
	if n := utf8.RuneCountInString(got); n != 5 {
		t.Fatalf("expected 5 characters, got %d (%q)", n, got)
	}
	// Verify byte truncation yields fewer runes than rune truncation.
	if utf8.RuneCountInString(TruncateBytes(s, 5)) >= 5 {
		t.Fatal("the byte unit should not yield the same character count as the character unit")
	}
}

func TestOneLineCollapsesWhitespace(t *testing.T) {
	got := OneLine("first line\n\nsecond line\twith tab   many spaces", 0)
	if strings.ContainsAny(got, "\n\t") {
		t.Fatalf("all whitespace should be folded, got %q", got)
	}
	if strings.Contains(got, "  ") {
		t.Fatalf("consecutive spaces should not be kept, got %q", got)
	}
	// Verify rune limit applies cleanly after whitespace collapse.
	got = OneLine("一二三四五六七八九十", 4)
	if n := utf8.RuneCountInString(got); n != 4 {
		t.Fatalf("expected 4 characters, got %d (%q)", n, got)
	}
}

func TestTruncateHTMLNeverCutsTagInHalf(t *testing.T) {
	// Verify TruncateHTML drops partial tags across every rune cutoff.
	s := `<b>标题</b>正文正文正文<a href="https://example.com/very/long/path">查看详情</a>`
	for limit := 1; limit <= utf8.RuneCountInString(s)+2; limit++ {
		got := TruncateHTML(s, limit)
		if n := utf8.RuneCountInString(got); limit > 0 && n > limit {
			t.Fatalf("max=%d: result of %d characters exceeds the limit", limit, n)
		}
		// Verify the tail never contains an unclosed "<" tag start.
		if lt := strings.LastIndex(got, "<"); lt >= 0 && !strings.Contains(got[lt:], ">") {
			t.Fatalf("max=%d: tail tag was cut off -> %q", limit, got)
		}
	}
}

func TestAssetLineOmitsExcess(t *testing.T) {
	if got := assetLine(nil, 3); got != "" {
		t.Fatalf("no assets should return an empty string, got %q", got)
	}
	if got := assetLine([]string{"a", "b"}, 3); got != "a, b" {
		t.Fatalf("everything should be listed when within the limit, got %q", got)
	}
	// State the total count when assetLine omits extra entries.
	got := assetLine([]string{"a", "b", "c", "d", "e"}, 2)
	if !strings.Contains(got, "5 in total") {
		t.Fatalf("the total of 5 should be stated, got %q", got)
	}
}

func TestSeverityAndStatusLabels(t *testing.T) {
	if AtLeast("", "low") {
		t.Fatal("an empty severity has ordinal 0 and should be blocked by any threshold")
	}
	if !AtLeast("critical", "") {
		t.Fatal("an empty threshold should let everything through")
	}
	if got := StatusLabel("fixed"); got != "Fixed" {
		t.Fatalf("wrong mapping for a known status, got %q", got)
	}
	// Return unknown statuses unchanged.
	if got := StatusLabel("weird_status"); got != "weird_status" {
		t.Fatalf("an unknown status should be echoed as-is, got %q", got)
	}
}

// TestTruncateHTMLNeverCutsEntity checks TruncateHTML drops incomplete HTML entities.
func TestTruncateHTMLNeverCutsEntity(t *testing.T) {
	s := "aaaa&amp;bbbb&lt;cccc&quot;dddd"
	for limit := 1; limit <= utf8.RuneCountInString(s)+2; limit++ {
		got := TruncateHTML(s, limit)
		// Verify the tail never holds an "&" without a semicolon.
		if amp := strings.LastIndex(got, "&"); amp >= 0 && !strings.Contains(got[amp:], ";") {
			t.Fatalf("max=%d: entity fragment %q left at the tail", limit, got[amp:])
		}
		if strings.Contains(got, "&amp\x00") {
			t.Fatalf("max=%d: a malformed entity appeared", limit)
		}
	}
}
