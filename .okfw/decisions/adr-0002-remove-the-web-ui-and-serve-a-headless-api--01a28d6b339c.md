---
x-okfw-id: "01a28d6b-339c-7168-9720-f550fce55e96"
title: "ADR-0002: Remove the Web UI and serve a headless API"
type: "ADR"
tags:
  - "adr"
  - "api"
  - "security"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "ARTEX-FS removes the Next.js console and serves only the API and MCP endpoints."
---

# ADR-0002: Remove the Web UI and serve a headless API


**Status:** Accepted
**Date:** 2026-12-19

## Context

The embedded Next.js Web UI adds 182 files, an npm lockfile, static file code, and browser cookie and CORS risks. Operators drive ARTEX-FS from scripts, CI, and external MCP clients.

## Decision

- Delete `web/`, `server/webui_embed.go`, `server/webui_stub.go`, `server/static_files.go`, and `github.com/andybalholm/brotli`.
- Return JSON `404` for every path outside `/api/` and `/mcp`.
- Keep Node 22 and pinned Playwright with Chromium in `Dockerfile.safe` so workers can test web targets such as Ory Kratos flows.

## Consequences

- The Go binary builds without `-tags embedui` and without a frontend build step.
- Browser-only auth paths (cookies, `?token=` queries, and wildcard CORS) disappear.
