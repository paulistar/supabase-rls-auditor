import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { formatJson, formatSarif, formatTable, scanDirectory, shouldFail } from '../src/index.js';

const VULNERABLE_DIR = path.resolve('tests/fixtures/vulnerable');
const SAFE_DIR = path.resolve('tests/fixtures/safe');

describe('supabase-rls-auditor rules', () => {
  it('detects all 7 rule categories in vulnerable fixtures', () => {
    const report = scanDirectory(VULNERABLE_DIR);
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    expect(ruleIds.has('missing-rls-enable')).toBe(true);
    expect(ruleIds.has('permissive-using-true')).toBe(true);
    expect(ruleIds.has('missing-tenant-filter')).toBe(true);
    expect(ruleIds.has('client-exposed-service-role')).toBe(true);
    expect(ruleIds.has('unsigned-webhook-endpoint')).toBe(true);
    expect(ruleIds.has('unindexed-foreign-key')).toBe(true);
    expect(ruleIds.has('public-storage-bucket-write')).toBe(true);
    expect(report.summary.total).toBeGreaterThanOrEqual(7);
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
    expect(sarifOut.runs[0].tool.driver.rules).toHaveLength(7);
    expect(sarifOut.runs[0].results.length).toBe(report.summary.total);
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
});
