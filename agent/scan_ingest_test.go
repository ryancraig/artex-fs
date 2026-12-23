package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseScanOutputNmap(t *testing.T) {
	t.Parallel()
	xmlData := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="198.51.100.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.com"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="nginx" version="1.25"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
    </ports>
  </host>
  <host>
    <address addr="198.51.100.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="filtered"/></port>
      <port protocol="tcp" portid="443"><state state="filtered"/></port>
    </ports>
  </host>
</nmaprun>`
	got, err := parseScanOutput([]byte(xmlData), "auto")
	if err != nil {
		t.Fatalf("parse nmap: %v", err)
	}
	if got.format != "nmap" || got.parsedRecords != 2 {
		t.Fatalf("format=%q records=%d", got.format, got.parsedRecords)
	}
	if len(got.assets) != 3 {
		t.Fatalf("assets=%d, want 3: %+v", len(got.assets), got.assets)
	}
	if len(got.inconclusiveFiltered) != 1 || !strings.Contains(got.inconclusiveFiltered[0], "198.51.100.20") {
		t.Fatalf("expected filtered-only inconclusive host, got %+v", got.inconclusiveFiltered)
	}
}

func TestParseScanOutputAllFourFormats(t *testing.T) {
	t.Parallel()
	t.Run("nuclei jsonl", func(t *testing.T) {
		jsonl := `{"template-id":"CVE-2024-1234","matched-at":"https://app.example.com/admin/debug","host":"https://app.example.com","ip":"198.51.100.10","info":{"name":"Admin Debug","severity":"high"}}` + "\n"
		got, err := parseScanOutput([]byte(jsonl), "auto")
		if err != nil {
			t.Fatalf("parse nuclei: %v", err)
		}
		if got.format != "nuclei" || len(got.notable["nuclei_hits"]) != 1 || !strings.Contains(got.notable["nuclei_hits"][0], "[high] CVE-2024-1234") {
			t.Fatalf("unexpected nuclei parse: %+v", got)
		}
	})
	t.Run("httpx jsonl", func(t *testing.T) {
		jsonl := `{"url":"https://app.example.com","status_code":200,"content_length":1024,"title":"Portal","host":"198.51.100.10","tech":["React"],"webserver":"nginx"}` + "\n"
		got, err := parseScanOutput([]byte(jsonl), "auto")
		if err != nil {
			t.Fatalf("parse httpx: %v", err)
		}
		if got.format != "httpx" || len(got.assets) != 1 || got.assets[0].StatusCode == nil || *got.assets[0].StatusCode != 200 {
			t.Fatalf("unexpected httpx parse: %+v", got)
		}
	})
	t.Run("ffuf json", func(t *testing.T) {
		doc := `{"commandline":"ffuf -u https://app.example.com/FUZZ","results":[{"url":"https://app.example.com/metrics","status":200,"length":512,"words":40,"lines":10}]}`
		got, err := parseScanOutput([]byte(doc), "auto")
		if err != nil {
			t.Fatalf("parse ffuf: %v", err)
		}
		if got.format != "ffuf" || len(got.assets) != 1 || got.assets[0].Type != "endpoint" {
			t.Fatalf("unexpected ffuf parse: %+v", got)
		}
	})
}

func TestIngestScanOutputConfinesToWorkspace(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outside, []byte(`{"commandline":"ffuf","results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inWork := filepath.Join(workDir, "ffuf.json")
	if err := os.WriteFile(inWork, []byte(`{"commandline":"ffuf","results":[{"url":"https://app.example.com/ok","status":200,"length":10}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(nil, "worker-1")
	tool := ts.ingestScanOutput()
	ctx := WithRunInfo(context.Background(), RunInfo{WorkDir: workDir})

	badIn := mustMarshalJSON(t, map[string]any{"path": outside})
	res, err := tool.Call(ctx, badIn, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "outside workspace") {
		t.Fatalf("expected outside-workspace error, got res=%q err=%v", res.Flatten(), err)
	}

	okIn := mustMarshalJSON(t, map[string]any{"path": "ffuf.json"})
	res, err = tool.Call(ctx, okIn, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"format":"ffuf"`) {
		t.Fatalf("expected valid ffuf summary, got res=%q err=%v", res.Flatten(), err)
	}
}
