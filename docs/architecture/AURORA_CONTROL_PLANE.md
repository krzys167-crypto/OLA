# OLA AURORA — Unified Control Plane

Status: architecture integrated / operational enablement remains fail-closed per module.

## Goal

AURORA is the single operator workspace and control plane for OLA. All existing modules are represented from one shell, while authority remains in OLA Core and the module-specific backend. The control plane must never fabricate connectivity, authorization, evidence, or Production GO.

## Control-plane layout

### Command Center
- HOME: real runtime health, readiness, source identity, gate summary.
- NINA: protected conversational surface.
- EXECUTION: controlled NINA -> Evidence -> IGOR -> Replay -> Human Gate workflow.
- EVIDENCE: tenant-bound evidence and run inspection.
- AUDIT: controlled recovery/replay tests.
- RELEASE: source SHA, CI/release evidence, final-production state, review/Human Gate state.

### Integrated modules

1. **OLA Core** — canonical API/auth/tenant and execution authority.
2. **NINA** — reasoning/operator interaction; never self-authorizes execution.
3. **IGOR** — independent verification of runtime/evidence/provenance.
4. **Evidence / Replay** — append-only evidence inspection and independent replay verification.
5. **Human Gate** — independent approver and current-tip binding.
6. **AURORA UI** — presentation and operator control plane only; not an authority root.
7. **AI Studio 3.6** — represented in AURORA but remains isolated until shared identity/tenant/evidence federation is implemented and tested.
8. **Events / Outbox** — operational status surface; active egress stays disabled until backend authorization, SSRF/egress and evidence contracts are satisfied.
9. **Revenue / Stripe** — payment/business control surface; LIVE authority remains entirely server-side and fail-closed.
10. **Release / Production Evidence** — exact-source CI, signatures, provenance, attestations, review and Human Gate are visible together but remain independent gates.

## Single state vocabulary

Every module reports one of:

- VERIFIED — backend evidence explicitly verifies the condition.
- READY — service is ready for its documented non-production/operational scope.
- REVIEW — human/operator decision still required.
- PARTIAL — integration exists but required capability is incomplete.
- STAGED — code/adapter exists but is intentionally not operationally enabled.
- UNKNOWN — evidence unavailable or not trustworthy.
- BLOCK — policy/security/evidence prevents the operation.
- NOT_CONNECTED — no real integration exists.

AURORA must not promote UNKNOWN, PARTIAL, STAGED, SKIPPED, or NOT_CONNECTED to VERIFIED.

## Control actions

Actions rendered by AURORA are enabled only when their backend authority exists and its prerequisites pass.

- Chat: requires tenant API key.
- Controlled run: requires authenticated tenant and real NINA/IGOR path.
- Evidence read: requires tenant-scoped authorization.
- Human approval: requires distinct approver and exact current chain tip.
- Recovery audit: requires authenticated test endpoint.
- AI Studio launch: local/isolated mode only until federation is VERIFIED.
- Event delivery controls: disabled until server-side integration is VERIFIED.
- Revenue controls: no client-side payment authorization; server state only.
- Merge/release/deploy: UI may display evidence; it cannot bypass GitHub/ruleset/signature/Human Gate.

## Panel contract

One panel shows, without synthesizing values:

| Area | Required evidence |
|---|---|
| Runtime | health/readiness response |
| Source | exact commit SHA from runtime/build evidence |
| NINA | run/chat backend response |
| IGOR | independent verifier status |
| Evidence | tenant/run-bound chain status |
| Replay | independent replay status |
| Human Gate | approval record tied to tip hash |
| Security | CI/security job evidence |
| Release | final-production + provenance/attestation evidence |
| Revenue | backend payment state |
| Events | backend outbox/delivery state |
| AI Studio | isolated service health; federation state separately |

## Definition of fully connected

The whole workspace may be called fully connected only when every enabled module:

1. uses a real backend route/service rather than UI simulation;
2. has explicit authentication/tenant scope;
3. has fail-closed negative tests;
4. emits or consumes defined evidence;
5. has UI-to-backend integration/E2E coverage;
6. exposes UNKNOWN/BLOCK when evidence is missing;
7. does not create a parallel authority or identity system.

Until then AURORA can present every module in one control plane, but incomplete modules must remain visibly PARTIAL/STAGED/NOT_CONNECTED.

## Production boundary

A unified panel is not Production GO. Production still requires its independent release, ruleset/review, source-binding, security, provenance, deployment and Human Gate evidence. This contract explicitly forbids the UI from bypassing those gates.
