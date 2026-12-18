import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, normalizeTableName, stripSqlComments } from '../utils/sql.js';

export const securityDefinerHardeningRule: RuleDefinition = {
  id: 'security-definer-hardening',
  title: 'Unhardened SECURITY DEFINER Function / RPC',
  severity: 'high',
  description:
    'Detects SECURITY DEFINER functions missing SET search_path, PUBLIC EXECUTE revocation, or tenant/auth.uid() predicate.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const findings: Finding[] = [];

    const revokedFuncs = new Set<string>();
    const revokeRegex =
      /REVOKE\s+(?:ALL|EXECUTE)\s+ON\s+FUNCTION\s+([a-zA-Z0-9_."`]+)\s*(?:\([^)]*\))?\s+FROM\s+(?:PUBLIC|anon)/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let rMatch: RegExpExecArray | null;
      while ((rMatch = revokeRegex.exec(clean)) !== null) {
        revokedFuncs.add(normalizeTableName(rMatch[1]));
      }
    }

    const fnStartRegex =
      /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."`]+)\s*\([^)]*\)[\s\S]*?(?=(?:\nCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|TABLE|VIEW|POLICY|TRIGGER)\b|$))/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = fnStartRegex.exec(clean)) !== null) {
        const block = match[0];
        if (!/SECURITY\s+DEFINER/i.test(block)) {
          continue;
        }

        const fnName = match[1];
        const normalized = normalizeTableName(fnName);
        const line = getLineNumber(file.content, match.index);
        const snippet = getLineSnippet(file.content, line);

        const missing: string[] = [];
        if (!/SET\s+search_path\s*=/i.test(block)) {
          missing.push('SET search_path = public, pg_temp');
        }
        if (!revokedFuncs.has(normalized)) {
          missing.push('REVOKE ALL ON FUNCTION ... FROM PUBLIC');
        }
        if (!/(?:auth\.uid\s*\(|tenant_id|organization_id|org_id)/i.test(block)) {
          missing.push('auth.uid() or tenant predicate');
        }

        if (missing.length > 0) {
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `SECURITY DEFINER function "${fnName}" is missing: ${missing.join(', ')}.`,
            recommendation: `Lock search_path (SET search_path = public, pg_temp), revoke EXECUTE from PUBLIC/anon, and enforce auth.uid() or tenant filtering inside "${fnName}".`,
            snippet
          });
        }
      }
    }

    return findings;
  }
};
