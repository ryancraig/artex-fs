---
name: nuclei-scan
description: Use this skill to run targeted Nuclei vulnerability scans and to ingest the results cleanly into Lantern.
---

# Nuclei Targeted Vulnerability Scanning

Run targeted, low-noise Nuclei scans against in-scope HTTP/network services. Write structured JSONL output to the work directory of the intent. Ingest the results deterministically with `ingest_scan_output`. Do not dump raw scanner stdout into context.

## Workflow

1. **Choose narrow, high-signal templates first** based on known fingerprints (`list_assets` / `record_fact` observations):
   - Always pass explicit `-tags` or `-t` that match the discovered stack (e.g. `-tags cve,misconfig,exposure,panel` or technology-specific tags like `-tags spring,tomcat,nginx,wordpress,jenkins,graphql`).
   - Avoid blind full-template runs across large target lists unless the intent explicitly asks for a broad sweep.
   - Respect any task operation constraints (rate limits, custom headers, User-Agent, excluded paths).

2. **Write structured JSONL output to the work directory of the intent**:
   ```bash
   nuclei -l targets.txt \
     -tags cve,misconfig,exposure,default-login \
     -severity critical,high,medium \
     -jsonl -o nuclei.jsonl \
     -silent
   ```
   - For a single target URL, use `-u https://target.example`.
   - When the task has authenticated cookies/headers, pass `-H "Cookie: ..."` or `-H "Authorization: ..."`.

3. **Ingest deterministically with `ingest_scan_output`**:
   - Call `ingest_scan_output(path="nuclei.jsonl", format="nuclei")`. Lantern then parses every JSONL hit and upserts discovered services/endpoints into the asset graph. It returns a compact summary of matched templates, severities, and URLs, and it does not fill the context window with raw JSON.

4. **Verify every hit before you call `report_finding`**:
   - **Never report a raw Nuclei template match directly as a confirmed finding.**
   - Re-verify each likely hit manually (`curl`, `WebFetch`, browser, or `oast_token` / `oast_poll` for blind templates). Verify exploitability and remove version-only false positives.
   - Once manually reproduced, call `report_finding` with reproducible command/HTTP evidence and real `traffic_refs` (if captured). Give the exact `location`: CWE identifier, target, method, path and parameter.
   - Record unconfirmed or informational hits concisely with `record_fact(confidence="inferred")` so the Planner can decide whether to dig deeper.
