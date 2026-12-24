import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

export const missingTenantFilterRule: RuleDefinition = {
  id: 'missing-tenant-filter',
  title: 'RLS Policy Missing Tenant or User Isolation Filter',
  severity: 'medium',
  description: 'Detects RLS policies that do not reference auth.uid(), tenant_id, or organization_id.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const findings: Finding[] = [];

    const policyRegex = /CREATE\s+POLICY\s+(?:"([^"]+)"|`([^`]+)`|([^\s]+))\s+ON\s+([a-zA-Z0-9_."`]+)([\s\S]*?);/gi;
    const isolationPattern = /\b(?:auth\.uid\b\s*\(|tenant_id\b|organization_id\b|org_id\b)/i;
    const denyAllPattern = /(?:USING|WITH\s+CHECK)\s*\(\s*\(*\s*false\s*\)*\s*\)/i;
    const permissiveTruePattern =
      /(?:USING|WITH\s+CHECK)\s*\((?:\s*\(*\s*(?:true|1\s*=\s*1)\s*\)*\s*|[\s\S]*?\bOR\s+\(*\s*(?:true|1\s*=\s*1)\b[\s\S]*?|\s*\(*\s*(?:true|1\s*=\s*1)\s*\)*\s+OR\b[\s\S]*?)\)/i;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = policyRegex.exec(clean)) !== null) {
        const policyName = match[1] ?? match[2] ?? match[3];
        const tableName = match[4];
        const body = match[5];

        if (denyAllPattern.test(body) || permissiveTruePattern.test(body)) {
          continue;
        }

        if (!isolationPattern.test(body)) {
          const line = getLineNumber(file.content, match.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `Policy "${policyName}" on "${tableName}" lacks auth.uid(), tenant_id, or organization_id isolation.`,
            recommendation: 'Scope the USING and WITH CHECK expressions to auth.uid() or a verified tenant_id / organization_id.',
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
