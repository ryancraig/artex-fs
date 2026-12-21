---
x-okfw-id: "01a28d6b-33c5-7cfe-9fb4-859342832535"
title: "ADR-0008: Headless API hardening"
type: "ADR"
tags:
  - "adr"
  - "api"
  - "security"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The API accepts Bearer headers only, rejects CORS, limits auth rates, and supports TLS 1.3 mTLS."
---

# ADR-0008: Headless API hardening


**Status:** Accepted
**Date:** 2026-12-19

## Context

Without a Web UI, Lantern can enforce strict machine-to-machine HTTP security controls.

## Decision

- Accept tokens only from the `Authorization: Bearer` header; remove cookie and `?token=` query auth.
- Remove wildcard CORS and reject cross-origin `Origin` headers with `403 Forbidden`.
- Set strict security headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`).
- Bind `127.0.0.1:8787` by default, add HTTP timeouts and header caps, and support optional TLS 1.3 with mutual TLS (`-tls-cert`, `-tls-key`, `-tls-client-ca`).
- Rate-limit `/api/auth/*`, shorten JWT TTL, verify strict JWT claims, and gate RCE-equivalent admin routes behind `LANTERN_ALLOW_UNSAFE_ADMIN_ENDPOINTS=1`.
- Store `.restore-pending` in `keyDir` with an HMAC-SHA256 tag keyed by `jwtKey`.

## Consequences

- API clients must send explicit Bearer headers and valid JSON that satisfy CUE schemas.
