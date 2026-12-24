import { Finding, RuleContext, RuleDefinition } from '../types.js';
import {
  getLineNumber,
  getLineSnippet,
  normalizeTableName,
  splitSqlStatements,
  stripSqlComments
} from '../utils/sql.js';

function skipBalancedParens(text: string, openParenIdx: number): number {
  let depth = 0;
  let i = openParenIdx;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'") {
      i++;
      while (i < text.length) {
        if (text[i] === "'") {
          if (text[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < text.length) {
        if (text[i] === '"') {
          if (text[i + 1] === '"') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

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
    const revokePrefixRegex =
      /^REVOKE\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+([a-zA-Z0-9_."`]+)\s*/i;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      for (const stmt of splitSqlStatements(clean)) {
        const rMatch = revokePrefixRegex.exec(stmt.text);
        if (!rMatch) continue;

        let restIdx = rMatch[0].length;
        if (stmt.text[restIdx] === '(') {
          const closeIdx = skipBalancedParens(stmt.text, restIdx);
          if (closeIdx === -1) continue;
          restIdx = closeIdx + 1;
        }
        const tail = stmt.text.slice(restIdx);
        if (/^\s*FROM\s+[\s\S]*\bPUBLIC\b/i.test(tail)) {
          revokedFuncs.add(normalizeTableName(rMatch[1]));
        }
      }
    }

    const fnPrefixRegex = /^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."`]+)\s*\(/i;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      for (const stmt of splitSqlStatements(clean)) {
        const fnMatch = fnPrefixRegex.exec(stmt.text);
        if (!fnMatch) continue;

        const openParenIdx = stmt.text.indexOf('(', fnMatch[1].length);
        if (openParenIdx === -1) continue;
        const closeParenIdx = skipBalancedParens(stmt.text, openParenIdx);
        if (closeParenIdx === -1) continue;

        const block = stmt.text;
        if (!/\bSECURITY\s+DEFINER\b/i.test(block)) {
          continue;
        }

        const fnName = fnMatch[1];
        const normalized = normalizeTableName(fnName);
        const line = getLineNumber(file.content, stmt.offset);
        const snippet = getLineSnippet(file.content, line);

        const missing: string[] = [];
        if (!/\bSET\s+search_path\s*=/i.test(block)) {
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
