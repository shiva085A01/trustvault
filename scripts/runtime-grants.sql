-- Run as the migration owner after upgrading the database. Supply an existing
-- non-owner login using psql -v runtime_role=trustvault_app -f scripts/runtime-grants.sql.
BEGIN;
GRANT USAGE ON SCHEMA public TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE ON public.users, public.documents, public.shares TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON public.sessions TO :"runtime_role";
GRANT USAGE ON SEQUENCE public.audit_log_seq_seq TO :"runtime_role";
REVOKE ALL ON public.audit_log FROM :"runtime_role";
GRANT SELECT, INSERT ON public.audit_log TO :"runtime_role";
COMMIT;
