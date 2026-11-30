# Google + Stripe evidence checklist

Candidate SHA: TBD after implementation patch

## Google
- [ ] real OIDC configuration present outside Git
- [ ] token verification test PASS
- [ ] wrong-audience test BLOCK
- [ ] expired-token test BLOCK
- [ ] cross-tenant test BLOCK
- [ ] account-linking test PASS/BLOCK per policy
- [ ] session/logout tests PASS

## Stripe
- [ ] webhook signature PASS
- [ ] invalid signature BLOCK
- [ ] replay/idempotency PASS
- [ ] LIVE/test mismatch BLOCK
- [ ] payment failure/cancel/incomplete BLOCK
- [ ] verified customer mapping is tenant-bound
- [ ] paid execution remains policy/Human-Gate bound

## Combined E2E
- [ ] Google user -> OLA tenant session
- [ ] tenant -> Stripe customer mapping
- [ ] checkout/subscription event -> verified backend state
- [ ] backend state -> AURORA display
- [ ] browser redirect cannot self-promote paid state
- [ ] account A cannot read/operate account B billing

## Release
- [ ] secrets scan PASS
- [ ] exact-source CI PASS
- [ ] security/provenance PASS
- [ ] final-production PASS
- [ ] ruleset/review requirements satisfied
- [ ] Human/release Gate satisfied

Decision: NO-GO until every required item has primary evidence.
