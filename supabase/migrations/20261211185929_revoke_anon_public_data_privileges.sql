-- Remove direct table and sequence privileges from unauthenticated API clients.
-- Authenticated users continue to rely on the existing ownership-based RLS policies.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM anon;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM anon;
