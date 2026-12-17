-- Safe SQL fixtures

CREATE TABLE public.organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL
);
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;

CREATE TABLE public.memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id),
  organization_id uuid NOT NULL REFERENCES public.organizations(id)
);
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;

CREATE INDEX idx_memberships_user_id ON public.memberships (user_id);
CREATE INDEX idx_memberships_organization_id ON public.memberships (organization_id);

CREATE POLICY tenant_isolation_select ON public.memberships
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

INSERT INTO storage.buckets (id, name, public)
VALUES ('private-docs', 'private-docs', false);

CREATE POLICY auth_upload_docs ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (bucket_id = 'private-docs' AND auth.uid()::text = (storage.foldername(name))[1]);
