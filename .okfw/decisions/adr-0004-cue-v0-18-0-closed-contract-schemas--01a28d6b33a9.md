---
x-okfw-id: "01a28d6b-33a9-7f28-bdf3-ff8a12c5f263"
title: "ADR-0004: CUE v0.18.0 closed contract schemas"
type: "ADR"
tags:
  - "adr"
  - "cue"
  - "schema"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Every JSON request, tool call, judge verdict, config file, and report passes CUE validation."
---

# ADR-0004: CUE v0.18.0 closed contract schemas


**Status:** Accepted
**Date:** 2026-12-19

## Context

ARTEX previously decoded JSON with raw `json.Unmarshal`, ignored errors in tool handlers, and allowed unknown fields across HTTP and MCP routes.

## Decision

- Pin `cuelang.org/go v0.18.0` (pure Go, `CGO_ENABLED=0`) to align with SSHadowForge.
- Store closed CUE definitions in `schema/` and embed them in the Go binary.
- Verify raw JSON through a single concurrency-safe `internal/schema.Validator` with `cue.Concrete(true)`.
- Return flattened per-path CUE errors to HTTP clients (`400 Bad Request`), MCP clients (`-32602`), and LLM agents for repair turns.

## Consequences

- Unknown keys and invalid enum values fail fast at every contract boundary.
- LLM tool and judge errors drive bounded self-repair instead of silent zero-values.
