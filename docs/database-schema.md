# Database schema reference

Snapshot inspected from the live Supabase project on 2026-12-11. This document describes the live schema. The repository now includes `supabase/migrations/20261211175841_nexora_initial_schema_rls.sql`, reconstructed from the live PostgreSQL catalog, plus the two subsequent audit-policy migrations. The baseline is an equivalent reconstruction, **not** the original migration text. Validate it on a clean development project before using it to recreate production.

All seven tables are in `public`, have RLS enabled, and had zero rows at inspection time.

## Tables

- `profiles`: `id uuid PK -> auth.users.id`, `display_name text nullable`, `created_at timestamptz default now()`, `updated_at timestamptz default now()`.
- `workspaces`: `id uuid PK default gen_random_uuid()`, `owner_user_id uuid -> auth.users.id`, `name text` (1–120 chars), `created_at timestamptz default now()`, `updated_at timestamptz default now()`.
- `ai_assets`: `id uuid PK`, `owner_user_id uuid -> auth.users.id`, `workspace_id uuid -> workspaces.id`, `name text` (1–160 chars), nullable `provider`, `model_name`, `endpoint_url`, `environment text` default `development` constrained to development/staging/production, created/updated timestamps.
- `scans`: `id uuid PK`, `owner_user_id uuid -> auth.users.id`, `workspace_id uuid -> workspaces.id`, nullable `asset_id uuid`, `scan_type text` default baseline, `status text` default queued, nullable `risk_score numeric` constrained 0–100, `summary jsonb` default {}, nullable `started_at/completed_at timestamptz`, `created_at timestamptz default now()`. Allowed scan types: baseline, prompt_injection, jailbreak, data_leakage, toxicity, custom. Allowed statuses: queued, running, completed, failed, cancelled.
- `findings`: `id uuid PK`, `owner_user_id uuid -> auth.users.id`, `scan_id uuid -> scans.id`, `category text`, `severity text` constrained critical/high/medium/low/info, `title text`, `description text`, `evidence jsonb` default {}, nullable `remediation text`, `status text` default open constrained open/accepted/fixed/false_positive, `created_at timestamptz default now()`.
- `guardrail_policies`: `id uuid PK`, `owner_user_id uuid -> auth.users.id`, `workspace_id uuid -> workspaces.id`, `name text` (1–120 chars), nullable `description text`, `rules jsonb` default {}, `enabled boolean` default true, created/updated timestamps.
- `audit_events`: `id uuid PK`, `owner_user_id uuid -> auth.users.id`, nullable `workspace_id uuid -> workspaces.id`, `action text`, nullable `resource_type text`, nullable `resource_id uuid`, `metadata jsonb` default {}, `created_at timestamptz default now()`.

## Row-level security policies observed

All policies target the `authenticated` role.

- `profiles_select_own`: SELECT where `auth.uid() = id`.
- `profiles_insert_own`: INSERT check `auth.uid() = id`.
- `profiles_update_own`: UPDATE using and check `auth.uid() = id`.
- `workspaces_owner_all`: ALL using and check `auth.uid() = owner_user_id`.
- `ai_assets_owner_all`: ALL using owner match; check also requires the referenced workspace to belong to the caller.
- `scans_owner_all`: ALL using owner match; check requires caller-owned workspace and, when supplied, a caller-owned asset.
- `findings_owner_all`: ALL using owner match; check requires referenced scan to belong to caller.
- `guardrail_policies_owner_all`: ALL using owner match; check requires caller-owned workspace.
- `audit_events_owner_all`: ALL using owner match; check requires workspace to be null or caller-owned.

## Important verification gaps

- The original migration text was not exposed; the checked-in baseline is reconstructed from live catalog metadata and should be validated against a clean development database.
- No test-user data was present during inspection, so cross-user isolation has not yet been demonstrated with authenticated runtime tests.
- Verify the schema and RLS policies against a clean development Supabase project before using this repository to recreate production.
