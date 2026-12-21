---
x-okfw-id: "01a29a14-b822-713b-adba-a3723b601553"
title: "ADR-0011: Mandatory scope and network enforcement"
type: "ADR"
tags:
  - "adr"
  - "security"
  - "scope"
x-okfw-created: "2026-12-21T13:29:38-06:00"
x-okfw-timestamp: "2026-12-21T13:29:38-06:00"
description: "Each task needs an approved scope, and Lantern checks it in tools, proxies, probes and firewall rules."
---

# ADR-0011: Mandatory scope and network enforcement

**Status:** Accepted
**Date:** 2026-12-21

## Context

The scope policy was optional, and the guard read only four tools. An agent could go to a system that the owner did not approve.

## Decision

- Refuse a task that has no allowed host or CIDR range. Do this when a task starts, when it resumes and when the server starts.
- Use the policy file and the task scope together. A target must agree with both.
- Do not let an agent of Lantern write a scope. A task that it creates uses the scope of the parent or source task.
- An MCP token with a company limit must name a scope that the company owns.
- Refuse tool input that the guard cannot read.
- Check the scope again in each proxy, the Repeater, the custom tools and the asset probes.
- Give the operator `docker-compose.restricted.yml`. Its firewall container owns the network, so Lantern cannot start before the rules are active.

## Consequences

- A client that creates tasks must send `scope`, or the server must have a policy file.
- An external MCP client can send its own scope. Set a policy file or a company limit on the token to restrict it.
- A proxy does not know which task sent a request. It permits the scope of each active task, and of a completed task for one hour after its last tool call.
- The guard cannot read a script file, and it does not check the address that a target name gives. The firewall rules do.
- The firewall permits the DNS server of Docker. A script can then send data in DNS names.
- An operator can change a scope with `PUT /api/tasks/{id}/scope-policy`.
