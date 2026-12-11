# NEXORA — AI Security & Governance MVP

NEXORA is an early-stage MVP for registering AI assets, running rule-based text risk assessments, managing workspace guardrail policies, and evaluating requests through an authenticated policy gateway.

## Current deployment snapshot

Recovered from the live Supabase project on 2026-12-11.

| Edge Function | Deployed version | JWT verification |
|---|---:|---|
| `nexora-app` | 4 | Disabled (the app serves the public sign-in page; Supabase Auth protects user data) |
| `nexora-scan` | 4 | Required |
| `nexora-gateway` | 2 | Required |

Supabase project reference: `weewjkhkdsigyalpfafq`  
Region: Frankfurt (`eu-central-1`)

## Repository contents

- `supabase/functions/nexora-app/index.ts` — single-page web application and Supabase Auth client.
- `supabase/functions/nexora-scan/index.ts` — authenticated scanner endpoint.
- `supabase/functions/nexora-scan/engine.js` — rule-based assessment engine.
- `supabase/functions/nexora-gateway/index.ts` — authenticated policy gateway and audit metadata writer.
- `supabase/functions/nexora-gateway/engine.js` — gateway evaluation rules.
- `supabase/functions/nexora-scan/engine_test.ts` and `supabase/functions/nexora-gateway/engine_test.ts` — initial Deno regression tests.

These function files are copied from the currently deployed Supabase function source. They are a source recovery snapshot, not a claim that a full local build or end-to-end test has passed.

## Local test commands

Run the rule-engine tests with Deno:

```bash
deno test supabase/functions/nexora-scan/engine_test.ts
deno test supabase/functions/nexora-gateway/engine_test.ts
```

These test files have been added to the repository. GitHub Actions run #1 completed successfully: **8 rule-engine tests passed, 0 failed** (5 scanner tests and 3 gateway tests). GitHub Actions run #2 completed successfully: **8 rule-engine tests passed** and the PostgreSQL 17 integration job successfully applied all three migrations and verified workspace isolation plus audit-log append-only behavior. This validates the reconstructed schema on a clean PostgreSQL instance, but does not validate the live authenticated HTTP flow.

## Important product limitations

- The scanner uses pattern/rule matching; it is not a live model penetration test.
- The gateway currently evaluates policy and returns allow/block. It does **not** forward input to an LLM.
- Input text is not intentionally retained by the gateway; audit events contain decision metadata.
- This MVP is not a compliance certification or an enterprise-ready security guarantee.
- Runtime testing with a real authenticated test user and workspace is still required.

## Security notes

- Never commit Supabase `service_role` keys, secret keys, access tokens, or user credentials.
- The web app uses a public publishable key. Public keys are intended for browser use; authorization must remain enforced by Auth and RLS.
- Keep `nexora-scan` and `nexora-gateway` JWT verification enabled.
- Review CORS allowlists, rate limiting, audit-write handling, and workspace ownership tests before any public pilot.

## Database

The live database reports one migration entry: `nexora_initial_schema_rls` (version `20261211175841`). The original migration SQL was not exposed by the migration-list endpoint. A baseline migration file has now been reconstructed from the live PostgreSQL catalog, then followed by the two hardening migrations listed by Supabase. The baseline is an equivalent schema snapshot, not a byte-for-byte recovery of the original SQL. Review it on a clean development project before using it to recreate production.

## Next steps

1. Validate the reconstructed migrations on a clean development database.
2. Run authenticated runtime tests for login, workspace isolation, scanner, gateway, and audit writes.
4. Add rate limiting and review audit logging failure behavior.
5. Add an LLM provider adapter only after input/output guardrails and secret handling are designed and tested.
