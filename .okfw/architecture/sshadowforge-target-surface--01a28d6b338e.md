---
x-okfw-id: "01a28d6b-338e-7b5d-a095-2e529d3be4c8"
title: "SSHadowForge target surface"
type: "Architecture"
tags:
  - "architecture"
  - "sshadowforge"
  - "security"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The SSH, HTTP, ACP, NATS, and mTLS boundaries that ARTEX-FS tests on SSHadowForge."
---

# SSHadowForge target surface


ARTEX-FS tests the security posture of SSHadowForge on Docker or Podman stacks.

## Target surfaces

- `sfd-gitd`: SSH Git server with Ed25519 keys, ACP agent certificates, and dual-principal `keto-cue` checks.
- `sfd-gateway`: HTTP write and query API with CUE event contracts, SSHSIG signatures, and Hydra JWT checks.
- `sfd-gatekeeper` and `sfd-branch-update`: Git receive hooks that enforce repository rules and sign branch events.
- Metrics doors (`:9464`): TLS 1.3 listeners that must reject clients without a trusted Prometheus client certificate.
- Internal services: NATS JetStream (`:4222`) and PostgreSQL (`:5432`) must stay isolated from untrusted callers.

## Isolation rule

ARTEX-FS must never share an ACP instance with the SSHadowForge stack under test. See [ADR-0010](/decisions/adr-0010-opt-in-acp-authentication-and-isolation--01a28d6b33d4.md).
