-- Vulnerable SQL fixtures for supabase-rls-auditor

-- 1. Missing RLS enable + 6. Unindexed foreign key
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid REFERENCES public.organizations(id),
  amount_cents integer NOT NULL
);

-- 2. Permissive USING (true) policy
CREATE TABLE public.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY allow_all_projects ON public.projects
  FOR SELECT
  USING (true);

-- 3. Missing tenant filter
CREATE POLICY role_only_projects ON public.projects
  FOR UPDATE
  USING (current_setting('request.jwt.claim.role', true) = 'editor');

-- 7. Public storage bucket & anonymous write policy
INSERT INTO storage.buckets (id, name, public)
VALUES ('avatars', 'avatars', true);

CREATE POLICY anon_upload_avatars ON storage.objects
  FOR INSERT
  TO anon
  WITH CHECK (bucket_id = 'avatars');

-- 8. View without security_invoker = true (PG15+)
CREATE VIEW public.project_summaries AS
  SELECT id, tenant_id FROM public.projects;

-- 9. Unhardened SECURITY DEFINER RPC
CREATE OR REPLACE FUNCTION public.get_project_metrics(p_limit int)
RETURNS TABLE(id uuid)
LANGUAGE sql
SECURITY DEFINER
AS $$
  SELECT id FROM public.projects LIMIT p_limit;
$$;

-- 10. Broad default privileges exposing future tables/views to anon
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO anon;
