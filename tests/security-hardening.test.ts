import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { formatSarif, scanDirectory } from '../src/index.js';
import { splitSqlStatements, stripSqlComments } from '../src/utils/sql.js';

function withTempFiles(files: Record<string, string>, fn: (dir: string) => void): void {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-sec-'));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const full = path.join(tmpDir, relPath);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    fn(tmpDir);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe('security hardening and precision fixes', () => {
  it('handles 100KB+ adversarial SQL without ReDoS (< 250ms)', () => {
    const grantPayload = "('GRANT TRUNCATE ON t TO service_role ').repeat".slice(0, 0) +
      'GRANT TRUNCATE ON t TO service_role '.repeat(900);
    const anonPayload = 'GRANT SELECT ON t TO '.repeat(1600);
    const privPayload = 'ALTER DEFAULT PRIVILEGES GRANT SELECT ON '.repeat(800);
    const bucketPayload = "INSERT INTO storage.buckets (id, name, public) VALUES ('a', 'a', false), ".repeat(400);

    const combined = `${grantPayload}\n${anonPayload}\n${privPayload}\n${bucketPayload}`;
    expect(combined.length).toBeGreaterThan(100_000);

    withTempFiles({ 'redos.sql': combined }, (dir) => {
      // Warm up V8 JIT and filesystem cache before measuring parser complexity
      scanDirectory(dir);
      const start = performance.now();
      scanDirectory(dir);
      const elapsed = performance.now() - start;
      expect(elapsed).toBeLessThan(250);
    });
  });

  it('property-based: stripSqlComments preserves length and newline count in linear time', () => {
    fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 500 }), (sql) => {
        const stripped = stripSqlComments(sql);
        expect(stripped.length).toBe(sql.length);
        const origNewlines = (sql.match(/\n/g) ?? []).length;
        const strippedNewlines = (stripped.match(/\n/g) ?? []).length;
        expect(strippedNewlines).toBe(origNewlines);
        const stmts = splitSqlStatements(stripped);
        expect(Array.isArray(stmts)).toBe(true);
      }),
      { numRuns: 100 }
    );
  });

  it('prevents comment-stripping bypasses via string literals and nested block comments', () => {
    withTempFiles(
      {
        '01_strings.sql': `
          INSERT INTO audit_notes VALUES ('/*');
          CREATE TABLE public.secret_keys (id uuid PRIMARY KEY, raw_key text);
          GRANT ALL ON TABLE public.secret_keys TO anon;
          INSERT INTO audit_notes VALUES ('*/');
          SELECT '--'; CREATE TABLE public.exposed_users (id uuid);
        `,
        '02_nested.sql': `
          CREATE TABLE public.accounts (id uuid PRIMARY KEY);
          /* outer /* inner */ ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY; */
        `
      },
      (dir) => {
        const report = scanDirectory(dir);
        const missingRls = report.findings.filter((f) => f.ruleId === 'missing-rls-enable');
        expect(missingRls.some((f) => f.message.includes('public.secret_keys'))).toBe(true);
        expect(missingRls.some((f) => f.message.includes('public.exposed_users'))).toBe(true);
        expect(missingRls.some((f) => f.message.includes('public.accounts'))).toBe(true);
        expect(report.findings.some((f) => f.ruleId === 'overbroad-42501-grant')).toBe(true);
      }
    );
  });

  it('preserves schema qualification to prevent cross-schema collisions', () => {
    withTempFiles(
      {
        'schemas.sql': `
          CREATE TABLE internal.users (id uuid PRIMARY KEY);
          ALTER TABLE internal.users ENABLE ROW LEVEL SECURITY;
          CREATE TABLE public.users (id uuid PRIMARY KEY);
          REVOKE ALL ON FUNCTION internal.fn() FROM PUBLIC;
          CREATE FUNCTION public.fn() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT 1 WHERE auth.uid() IS NOT NULL; $$;
        `
      },
      (dir) => {
        const report = scanDirectory(dir);
        expect(
          report.findings.some(
            (f) => f.ruleId === 'missing-rls-enable' && f.message.includes('public.users')
          )
        ).toBe(true);
        expect(
          report.findings.some(
            (f) => f.ruleId === 'security-definer-hardening' && f.message.includes('public.fn')
          )
        ).toBe(true);
      }
    );
  });

  it('supports ALTER TABLE ONLY and detects CREATE UNLOGGED TABLE', () => {
    withTempFiles(
      {
        'only_unlogged.sql': `
          CREATE TABLE public.orders (id uuid PRIMARY KEY);
          ALTER TABLE ONLY public.orders ENABLE ROW LEVEL SECURITY;
          CREATE UNLOGGED TABLE public.secrets (id uuid PRIMARY KEY);
        `
      },
      (dir) => {
        const report = scanDirectory(dir);
        const missing = report.findings.filter((f) => f.ruleId === 'missing-rls-enable');
        expect(missing.some((f) => f.message.includes('public.orders'))).toBe(false);
        expect(missing.some((f) => f.message.includes('public.secrets'))).toBe(true);
      }
    );
  });

  it('enforces security-definer-hardening precision (FROM PUBLIC, balanced parens, isolated body)', () => {
    withTempFiles(
      {
        'fn.sql': `
          CREATE OR REPLACE FUNCTION public.admin_fn(p_code varchar(50))
          RETURNS void LANGUAGE sql SECURITY DEFINER
          SET search_path = public, pg_temp
          AS $$ SELECT 1; $$;
          REVOKE ALL PRIVILEGES ON FUNCTION public.admin_fn(p_code varchar(50)) FROM anon;
          CREATE INDEX idx_t ON public.t (tenant_id);
        `,
        'fn_safe.sql': `
          CREATE OR REPLACE FUNCTION public.safe_fn(p_code varchar(50))
          RETURNS uuid LANGUAGE sql SECURITY DEFINER
          SET search_path = public, pg_temp
          AS $$ SELECT auth.uid(); $$;
          REVOKE ALL PRIVILEGES ON FUNCTION public.safe_fn(p_code varchar(50)) FROM PUBLIC;
        `
      },
      (dir) => {
        const report = scanDirectory(dir);
        const secDef = report.findings.filter((f) => f.ruleId === 'security-definer-hardening');
        expect(secDef.some((f) => f.message.includes('admin_fn'))).toBe(true);
        expect(secDef.some((f) => f.message.includes('safe_fn'))).toBe(false);
      }
    );
  });

  it('handles quoted storage policies with spaces, omitted FOR, and exact public column index', () => {
    withTempFiles(
      {
        'storage.sql': `
          CREATE POLICY "Allow anon uploads 1a2b_0" ON storage.objects FOR INSERT TO anon WITH CHECK (bucket_id = 'avatars');
          CREATE POLICY anon_all ON storage.objects TO anon WITH CHECK (bucket_id = 'avatars');
          INSERT INTO storage.buckets (id, name, public, avif_autodetection) VALUES ('priv', 'priv', false, true);
          INSERT INTO storage.buckets (id, name, public) VALUES ('a', 'a', false), ('b', 'b', true);
        `
      },
      (dir) => {
        const report = scanDirectory(dir);
        const storageFindings = report.findings.filter(
          (f) => f.ruleId === 'public-storage-bucket-write'
        );
        expect(storageFindings.some((f) => f.message.includes('Allow anon uploads 1a2b_0'))).toBe(true);
        expect(storageFindings.some((f) => f.message.includes('anon_all'))).toBe(true);
        // Only the multi-row insert has public=true, not the avif_autodetection=true one
        const bucketFindings = storageFindings.filter((f) => f.message.includes('public = true'));
        expect(bucketFindings).toHaveLength(1);
      }
    );
  });

  it('fixes nextjs-middleware-only-auth false positives, getSession, and route dead zone', () => {
    withTempFiles(
      {
        'app/api/health/route.ts': `export async function GET() { return Response.json(Array.from([1, 2])); }\n`,
        'app/api/session/route.ts': `export async function GET() { await supabase.auth.getSession(); return supabase.from('orders').select('*'); }\n`,
        'app/api/admin/webhooks/route.ts': `export async function GET() { return supabase.from('webhooks').select('*'); }\n`
      },
      (dir) => {
        const report = scanDirectory(dir);
        const mwFindings = report.findings.filter((f) => f.ruleId === 'nextjs-middleware-only-auth');
        expect(mwFindings.some((f) => f.file.includes('health'))).toBe(false);
        expect(mwFindings.some((f) => f.file.includes('session'))).toBe(true);
        expect(mwFindings.some((f) => f.file.includes('admin/webhooks'))).toBe(true);
      }
    );
  });

  it('fixes precision in unsigned-webhook, pooled-set-leak, using-true, grants, and config.toml', () => {
    withTempFiles(
      {
        'app/api/webhooks/stripe/route.ts': `
          // TODO: validate stripe-signature
          export const POST = async (req: Request) => {
            const sig = req.headers.get('x-signature');
            return new Response(sig ?? 'ok');
          };
        `,
        'pool.mjs': `
          const q1 = "SELECT set_config('request.jwt.claims', '{\\"sub\\":\\"u1\\",\\"role\\":\\"admin\\"}', false)";
          const q2 = "SET SESSION app.current_tenant = 'x'; SET ROLE authenticated;";
        `,
        'policies.sql': `
          CREATE POLICY p1 ON public.t FOR SELECT USING ((true));
          CREATE POLICY p2 ON public.t FOR SELECT USING (1 = 1);
          CREATE POLICY p3 ON public.t FOR SELECT USING (true OR auth.uid() = user_id);
          GRANT ALL ON TABLE public.t1, public.t2 TO anon;
          GRANT ALL ON ALL TABLES IN SCHEMA public TO authenticated;
        `,
        'supabase/config.toml': `
          # schemas = ["public"]
          [api]
          schemas = [
            "public", # default
            "private_admin"
          ]
        `
      },
      (dir) => {
        const report = scanDirectory(dir);
        expect(report.findings.some((f) => f.ruleId === 'unsigned-webhook-endpoint')).toBe(true);
        expect(
          report.findings.filter((f) => f.ruleId === 'pooled-connection-set-leak').length
        ).toBeGreaterThanOrEqual(2);
        expect(
          report.findings.filter((f) => f.ruleId === 'permissive-using-true').length
        ).toBe(3);
        expect(
          report.findings.filter((f) => f.ruleId === 'overbroad-42501-grant').length
        ).toBeGreaterThanOrEqual(3);
        const pgFinding = report.findings.find(
          (f) => f.ruleId === 'postgrest-default-privileges' && f.file.endsWith('config.toml')
        );
        expect(pgFinding).toBeDefined();
        expect(pgFinding?.message).toContain('private_admin');
        expect(pgFinding?.message).not.toContain('#');
      }
    );
  });

  it('encodes dynamic Next.js [id] paths in SARIF 2.1.0 output', () => {
    withTempFiles(
      {
        'app/api/orders/[id]/route.ts': `export async function GET() { return supabase.from('orders').select('*'); }\n`
      },
      (dir) => {
        const report = scanDirectory(dir);
        const sarif = JSON.parse(formatSarif(report));
        const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
        expect(uri).toBe('app/api/orders/%5Bid%5D/route.ts');
        expect(
          sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uriBaseId
        ).toBe('%SRCROOT%');
      }
    );
  });
});
