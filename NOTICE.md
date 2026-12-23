# Notice

Lantern (`infrashift/lantern`) is an open-source derivative of FailSafe ARTEX and upstream ARTEX.

## Fork Lineage

- **Immediate upstream:** [failsafe-security/artex](https://github.com/failsafe-security/artex)
- **Forked release:** `v0.3.32-failsafe.3` (base commit `d97ca27`, release commit `e4d45ea`)
- **Original upstream:** [Autumn-27/artex](https://github.com/Autumn-27/artex) (`v0.3.32`)
- **Target initial release:** `infrashift/lantern v0.1.0` (pre-release evaluation and user testing)

## Purpose and Scope

Lantern shines a bright light on authorized endpoints so defenders can see what services expose.
It does not hide, spoof, or mask client signatures, and it is not a stealth red-team tool.

Major changes in this fork include:

- Rebrand from ARTEX to Lantern (`cmd/lantern`, `cmd/lantern-gate`, `lantern.infrashift.io/v1`).
- Removal of the bundled Web UI and upstream online self-update mechanism.
- Hardened headless HTTP and MCP APIs, with optional ACP (`Oathkeeper` + `keto-cue`) checks on the MCP API.
- Closed CUE v0.18.0 contract schemas across config, tools, judge verdicts, and reports.
- OASIS SARIF 2.1.0 export, versioned `PentestReport` envelopes, and the `lantern-gate` policy CLI.
- Strict CUE scope guardrails, token budgets, NASA Power of 10 checks, and ASD-STE100 documentation.

## License

This software remains licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.
See [LICENSE](LICENSE) for the full license text and obligations.
