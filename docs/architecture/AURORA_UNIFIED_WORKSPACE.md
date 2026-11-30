# OLA AURORA — Unified Workspace integration contract

Status: STAGED / NO-GO for production until exact-source CI and Human Gate complete.

## Objective

AURORA remains the single OLA operator frontend. Existing core capabilities are integrated into that surface rather than cloning a second OLA runtime or inventing parallel authority paths.

## Existing connected core surfaces

The current `web/index.html` already exposes the OLA Core surfaces for health, NINA chat, controlled NINA/IGOR execution, evidence lookup, recovery/audit, and independent human approval. The UI must continue to treat backend responses as authority and must not synthesize VERIFIED/GO state.

## Module map

| Module | Integration target | Trust/evidence contract | Production state |
|---|---|---|---|
| NINA Chat | `/chat` | tenant API key; output is conversation, not execution approval | existing |
| Controlled execution | `/nina-run` | NINA -> Evidence -> IGOR -> Replay -> Human Gate | existing |
| Human approval | `/nina-run/{run_id}/approve` | independent approver, current chain tip, fail-closed | existing |
| Evidence | `/evidence/{id}` | tenant-bound lookup; no cross-tenant UI retention | existing |
| Recovery Audit | `/audit` | controlled recovery evidence, not production incident claim | existing |
| Runtime status | `/health` plus readiness when exposed by backend | never fabricate telemetry | existing/partial |
| AI Studio 3.6 | isolated service on local port 8001 | separate auth/tenant/evidence until explicit federation exists | staged/partial |
| Events/outbox | `ola_events` package | isolated durable delivery primitives; no independent authority | staged, no public UI action |
| Revenue/Stripe | existing backend revenue and webhook surfaces | server-side payment verification; UI must not self-promote payment/execution | backend-integrated; dedicated AURORA control pending |
| Production evidence | CI evidence / final-production | exact-source SHA; Human Gate remains separate | operator evidence only; NO-GO until gates pass |

## Hard boundaries

1. Do not create a second tenant/auth system in AURORA.
2. Do not expose internal system evidence record creation through the public UI.
3. Do not treat AI Studio as sharing OLA identity or Evidence Graph until backend federation is implemented and tested.
4. Do not expose events/outbox network dispatch from the frontend while the integration is staged.
5. Do not convert CI, payment, model, or runtime UNKNOWN/PENDING/SKIPPED states into PASS.
6. Do not infer Production GO from green subordinate checks; final-production, ruleset/review requirements, and Human Gate remain independent gates.

## UI integration plan

AURORA navigation is the single presentation layer:

- **HOME** — health plus gate summary from real APIs only.
- **NINA** — `/chat`.
- **EXECUTION** — `/nina-run`, IGOR/replay status, independent approval.
- **EVIDENCE** — tenant-scoped evidence lookup and source/run identifiers.
- **AUDIT** — controlled recovery test.
- **AI STUDIO** — explicit isolated-mode link/status; labelled PARTIAL until identity/evidence federation exists.
- **REVENUE** — status/control surface only after backend supplies a safe authenticated read model; no client-side payment authority.
- **EVENTS** — status/control surface only after backend integration and authorization contract exists; no direct outbound URL/action control from untrusted input.
- **SYSTEM** — health/readiness and release-source identity when backend exposes them.

## Acceptance criteria for 'connected'

A module is CONNECTED only when all are true:

- real backend route/service exists;
- authentication/tenant boundary is defined;
- negative authorization test exists;
- UI calls the real route without inventing state;
- audit/evidence semantics are defined;
- integration/E2E test covers the UI-to-backend flow;
- failure is fail-closed;
- no unresolved high-risk gate is relabelled as PASS.

Anything else is visibly `STAGED`, `PARTIAL`, `NOT CONNECTED`, or `UNKNOWN`.

## Release decision

This document authorizes architecture convergence only. It does not authorize merge, deployment, payment LIVE mode, AI Studio federation, events egress, or Production GO.
