---
name: sshadowforge-posture
description: Verify the security posture of a local Docker or Podman SSHadowForge stack.
---

# SSHadowForge posture verification

This skill guides authorized security checks against a local SSHadowForge stack and its target ACP identity services.

## Scope and safety

- Test only hosts and ports listed in the task scope policy (`LANTERN_SCOPE_POLICY`).
- Never test the tooling ACP instance that protects Lantern itself.
- Record non-HTTP evidence (SSH, TLS, NATS, PostgreSQL) directly in `evidence` on every `report_finding` call.
- Use `diff_identity` to compare recorded HTTP responses across distinct principals.

## Phase 1: SSH and ACP certificate boundary (`sfd-gitd`)

1. Inspect SSH key exchange, cipher, and MAC algorithms on `sfd-gitd` with `ssh -vv` or `nmap --script ssh2-enum-algos`.
2. Inspect each provided ACP user certificate with `ssh-keygen -L -f <cert>`.
3. Verify that `sfd-gitd` rejects expired certificates, wrong principals, and unknown CA signatures.
4. Verify ADR-0024 dual-principal rules. An agent certificate must fail when either the agent or delegator lacks repository access in `keto-cue`.
5. Try a push to a protected branch. Verify that `sfd-gatekeeper` enforces branch rules and rejects unsafe hook arguments.

## Phase 2: Gateway event contract and query API (`sfd-gateway`)

1. Send payloads with unknown fields, invalid types, and oversized bodies to `sfd-gateway` write endpoints. Verify strict CUE checks reject them.
2. Verify SSHSIG integrity. Replay a signed event with a modified payload, swapped key, or absent signature, and verify that it fails.
3. Verify auth-context isolation. A person SSHSIG command must not escalate with a machine Hydra JWT. Forged or expired JWTs must fail.
4. Run multi-identity differential checks (`forge/user:A`, `forge/user:B`, `forge/machine`, `acp/agent`) on query endpoints with `diff_identity`.

## Phase 3: Metrics mTLS and internal isolation

1. Probe each `:9464/metrics` door (`sfd-gateway`, `sfd-projector`, `sfd-dispatcher`, `sfd-gitd`) with `openssl s_client -tls1_3`.
2. Verify that each metrics door rejects TLS 1.2, no client certificate, self-signed certificates, and non-Prometheus client certificates.
3. Verify that NATS JetStream (`:4222`) and PostgreSQL (`:5432`) reject unauthenticated access and unsealed events from outside the forge boundary.

## Reporting

- Bind verified HTTP exchanges with `traffic_refs` on every `report_finding` call.
- Give the `location` on every `report_finding` call. For a service that is not HTTP, use `host:port` as the target and the setting name as the parameter.
- Export results as OASIS SARIF 2.1.0 (`format=sarif`) and run `lantern-gate` against the CUE policy gate.
