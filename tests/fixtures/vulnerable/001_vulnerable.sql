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
