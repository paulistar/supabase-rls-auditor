import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  formatJson,
  formatSarif,
  formatTable,
  runConcurrentTenantIsolationProbe,
  scanDirectory,
  shouldFail
} from '../src/index.js';

const VULNERABLE_DIR = path.resolve('tests/fixtures/vulnerable');
const SAFE_DIR = path.resolve('tests/fixtures/safe');

describe('supabase-rls-auditor rules', () => {
  it('detects all 10 rule categories in vulnerable fixtures', () => {
    const report = scanDirectory(VULNERABLE_DIR);
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    expect(ruleIds.has('missing-rls-enable')).toBe(true);
    expect(ruleIds.has('permissive-using-true')).toBe(true);
    expect(ruleIds.has('missing-tenant-filter')).toBe(true);
    expect(ruleIds.has('client-exposed-service-role')).toBe(true);
    expect(ruleIds.has('unsigned-webhook-endpoint')).toBe(true);
    expect(ruleIds.has('unindexed-foreign-key')).toBe(true);
    expect(ruleIds.has('public-storage-bucket-write')).toBe(true);
    expect(ruleIds.has('view-missing-security-invoker')).toBe(true);
    expect(ruleIds.has('security-definer-hardening')).toBe(true);
    expect(ruleIds.has('postgrest-default-privileges')).toBe(true);
    expect(report.summary.total).toBeGreaterThanOrEqual(10);
  });

  it('reports zero findings on safe fixtures', () => {
    const report = scanDirectory(SAFE_DIR);
    expect(report.findings).toHaveLength(0);
    expect(report.summary.total).toBe(0);
  });

  it('detects service role key inside use client components', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-auditor-'));
    try {
      const envVar = ['SUPABASE', 'SERVICE', 'ROLE', 'KEY'].join('_');
      fs.writeFileSync(
        path.join(tmpDir, 'UnsafeClient.tsx'),
        `'use client';\nexport const key = process.env.${envVar};\n`
      );
      const report = scanDirectory(tmpDir);
      expect(report.findings.some((f) => f.ruleId === 'client-exposed-service-role')).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('audits quoted policy names containing spaces', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-quoted-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'quoted.sql'),
        `CREATE TABLE public.items (id uuid PRIMARY KEY);\nALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "Allow all users" ON public.items FOR SELECT USING (true);\n`
      );
      const report = scanDirectory(tmpDir);
      expect(report.findings.some((f) => f.ruleId === 'permissive-using-true')).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('output formatters and fail-on thresholds', () => {
  it('formats report as table, json, and valid SARIF 2.1.0', () => {
    const report = scanDirectory(VULNERABLE_DIR);

    const tableOut = formatTable(report);
    expect(tableOut).toContain('SEVERITY');
    expect(tableOut).toContain('missing-rls-enable');
    expect(tableOut).toContain('Summary:');

    const jsonOut = JSON.parse(formatJson(report));
    expect(jsonOut.summary.total).toBe(report.summary.total);
    expect(Array.isArray(jsonOut.findings)).toBe(true);

    const sarifOut = JSON.parse(formatSarif(report));
    expect(sarifOut.version).toBe('2.1.0');
    expect(sarifOut.runs[0].tool.driver.rules).toHaveLength(13);
    expect(sarifOut.runs[0].results.length).toBe(report.summary.total);
  });

  it('detects pooled-connection cross-tenant leaks in concurrent runtime probe', async () => {
    const isolated = await runConcurrentTenantIsolationProbe(
      { tenantId: 't-a', fetchRows: async () => [{ tenant_id: 't-a' }], extractTenantId: (r) => r.tenant_id },
      { tenantId: 't-b', fetchRows: async () => [{ tenant_id: 't-b' }], extractTenantId: (r) => r.tenant_id },
      5
    );
    expect(isolated.passed).toBe(true);
    expect(isolated.violations).toHaveLength(0);

    let sharedPoolState = 't-a';
    const leaky = await runConcurrentTenantIsolationProbe(
      {
        tenantId: 't-a',
        fetchRows: async () => {
          sharedPoolState = 't-a';
          await new Promise((r) => setTimeout(r, 5));
          return [{ tenant_id: sharedPoolState }];
        },
        extractTenantId: (r) => r.tenant_id
      },
      {
        tenantId: 't-b',
        fetchRows: async () => {
          sharedPoolState = 't-b';
          return [{ tenant_id: sharedPoolState }];
        },
        extractTenantId: (r) => r.tenant_id
      },
      3
    );
    expect(leaky.passed).toBe(false);
    expect(leaky.violations.length).toBeGreaterThan(0);
  });

  it('evaluates --fail-on severity thresholds accurately', () => {
    const lowOnly = [
      {
        ruleId: 'unindexed-foreign-key',
        title: 'Unindexed FK',
        severity: 'low' as const,
        file: '001.sql',
        line: 1,
        message: 'msg',
        recommendation: 'rec'
      }
    ];

    expect(shouldFail(lowOnly, 'high')).toBe(false);
    expect(shouldFail(lowOnly, 'medium')).toBe(false);
    expect(shouldFail(lowOnly, 'low')).toBe(true);
  });

  it('detects overbroad-42501-grant, nextjs-middleware-only-auth, and pooled-connection-set-leak', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-new-rules-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, '002_grants.sql'),
        `CREATE TABLE public.enquiries (id uuid PRIMARY KEY);
GRANT ALL ON TABLE public.enquiries TO anon;
SET app.current_tenant = 'tenant-a';
SELECT set_config('request.jwt.claims', '{"sub":"u1"}', false);
`
      );
      fs.mkdirSync(path.join(tmpDir, 'app', 'api', 'orders'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, 'middleware.ts'), 'export function middleware() {}');
      fs.writeFileSync(
        path.join(tmpDir, 'app', 'api', 'orders', 'route.ts'),
        `export async function GET() { return supabase.from('orders').select('*'); }\n`
      );

      const report = scanDirectory(tmpDir);
      const ids = new Set(report.findings.map((f) => f.ruleId));
      expect(ids.has('overbroad-42501-grant')).toBe(true);
      expect(ids.has('nextjs-middleware-only-auth')).toBe(true);
      expect(ids.has('pooled-connection-set-leak')).toBe(true);
      const mwFinding = report.findings.find((f) => f.ruleId === 'nextjs-middleware-only-auth');
      expect(mwFinding?.message).toContain('middleware.ts is present');

      // Handler without middleware.ts still flags missing in-handler auth
      fs.rmSync(path.join(tmpDir, 'middleware.ts'));
      const noMwReport = scanDirectory(tmpDir);
      const noMwFinding = noMwReport.findings.find((f) => f.ruleId === 'nextjs-middleware-only-auth');
      expect(noMwFinding?.message).toContain('data-access boundary');

      // Safe equivalents should not trigger the 3 new rules
      const safeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-new-safe-'));
      try {
        fs.writeFileSync(
          path.join(safeDir, '002_safe.sql'),
          `CREATE TABLE public.enquiries (id uuid PRIMARY KEY);
ALTER TABLE public.enquiries ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.enquiries FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT ON TABLE public.enquiries TO authenticated;
SET LOCAL app.current_tenant = 'tenant-a';
SELECT set_config('request.jwt.claims', '{"sub":"u1"}', true);
`
        );
        fs.mkdirSync(path.join(safeDir, 'app', 'api', 'orders'), { recursive: true });
        fs.writeFileSync(
          path.join(safeDir, 'app', 'api', 'orders', 'route.ts'),
          `export async function GET() { const { data: auth } = await supabase.auth.getUser(); if (!auth.user) return null; return supabase.from('orders').select('*'); }\n`
        );
        const safeReport = scanDirectory(safeDir);
        const safeIds = new Set(safeReport.findings.map((f) => f.ruleId));
        expect(safeIds.has('overbroad-42501-grant')).toBe(false);
        expect(safeIds.has('nextjs-middleware-only-auth')).toBe(false);
        expect(safeIds.has('pooled-connection-set-leak')).toBe(false);
      } finally {
        fs.rmSync(safeDir, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
