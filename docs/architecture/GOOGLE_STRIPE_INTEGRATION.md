# OLA di-OS — Google login + Stripe integration contract

Status: STAGED / fail-closed. This document does not enable LIVE payments or create production credentials.

## Objective

Add Google Sign-In to the existing OLA identity boundary and bind verified application users to the existing server-side Stripe/revenue subsystem. Do not create separate identity or payment authority in AURORA.

## Google identity

Use Google OpenID Connect / Google Identity Services for user authentication. Server-side integration must validate the ID token and establish OLA's own authenticated session/tenant context. Required configuration is supplied only by runtime secrets/configuration, never committed:

- GOOGLE_CLIENT_ID
- GOOGLE_CLIENT_SECRET when the selected server flow requires it
- exact allowed redirect URI(s)
- session signing/encryption material managed through the existing OLA secret boundary

Acceptance gates:

1. verify issuer, audience, expiry and signature using supported Google/OIDC libraries;
2. bind Google `sub` as the stable external identity, not email alone;
3. do not accept tenant/role/approval authority from client-provided claims;
4. explicit account-linking policy for existing OLA identities;
5. negative tests for invalid token, wrong audience, expired token, cross-tenant access and session fixation;
6. logout/revocation/session-expiry behavior is defined and tested;
7. AURORA shows UNKNOWN/BLOCK if identity evidence is unavailable.

## Stripe

The repository already contains `app/stripe_webhook.py`, `app/revenue.py`, `app/paid_order_execution.py`, `app/order_approval.py`, `app/business_runtime.py` and `revenue/index.html`. Extend these surfaces rather than creating a second Stripe subsystem.

Payment authority remains server-side. Browser state, success redirects and Google identity alone never prove payment.

Required runtime secrets/configuration remain external to Git:

- STRIPE_SECRET_KEY
- STRIPE_WEBHOOK_SECRET
- approved Price/Product IDs or an existing server-side catalog mapping
- public publishable key only if the chosen existing frontend flow requires it

Acceptance gates:

1. webhook signature verification is mandatory;
2. customer/subscription/order state is persisted server-side;
3. webhook/event idempotency and replay handling are tested;
4. payment failure, cancellation and incomplete subscription states fail closed;
5. LIVE/test-mode mismatch is rejected;
6. access/paid execution is derived from verified server-side state, never from redirect query parameters;
7. Google user-to-Stripe customer mapping is tenant-scoped and server-owned;
8. no direct execution follows a payment event without the existing policy/Human Gate contract where required.

## Unified flow

Google OIDC -> OLA session/tenant -> AURORA -> server-side billing state -> Stripe Checkout/Billing -> verified Stripe webhook -> OLA revenue/order state -> policy/Human Gate -> controlled execution -> Evidence.

## AURORA panel

Expose only evidence-backed states:

- Identity: SIGNED_OUT / AUTHENTICATED / BLOCK / UNKNOWN
- Billing: NO_CUSTOMER / INCOMPLETE / ACTIVE / PAST_DUE / CANCELED / UNKNOWN
- Payment mode: TEST / LIVE / BLOCKED_MISMATCH
- Access: derived by backend policy only

AURORA must never convert a Google login or browser checkout success into ACTIVE/PAID/VERIFIED by itself.

## Production blockers

Production enablement remains blocked until real Google OAuth credentials and redirect URIs are configured outside the repo, Stripe secrets/webhook endpoint and approved catalog are configured, exact-source CI passes, negative auth/payment tests pass, required review/ruleset evidence passes, and Human Gate/release policy is satisfied.
