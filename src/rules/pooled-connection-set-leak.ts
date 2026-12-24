import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

function findNonLocalSetConfigCalls(text: string): number[] {
  const offsets: number[] = [];
  const callRegex = /\bset_config\s*\(/gi;
  let match: RegExpExecArray | null;

  while ((match = callRegex.exec(text)) !== null) {
    const startIdx = match.index;
    let i = startIdx + match[0].length;
    let depth = 1;
    let argCount = 1;
    let lastCommaIdx = -1;

    while (i < text.length && depth > 0) {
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
          if (text[i] === '\\' && i + 1 < text.length) {
            i += 2;
            continue;
          }
          if (text[i] === '"') {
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
        if (depth === 0) break;
      } else if (ch === ',' && depth === 1) {
        argCount++;
        lastCommaIdx = i;
      }
      i++;
    }

    if (depth === 0 && argCount === 3 && lastCommaIdx !== -1) {
      const thirdArg = text.slice(lastCommaIdx + 1, i).trim().toLowerCase();
      if (thirdArg === 'false') {
        offsets.push(startIdx);
      }
    }
  }

  return offsets;
}

export const pooledConnectionSetLeakRule: RuleDefinition = {
  id: 'pooled-connection-set-leak',
  title: 'Session-Scoped SET Context Leak Across Pooled Connections',
  severity: 'high',
  description:
    'Detects non-local SET or set_config(..., false) calls that persist across PgBouncer/Supavisor pooled transactions.',
  check(ctx: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const sessionSetRegex =
      /\bSET\s+(?:SESSION\s+)?(?!LOCAL\b)(?!search_path\b)(?:(?:app\.[a-zA-Z0-9_]+|request\.jwt\.[a-zA-Z0-9_.]+)\s*(?:=|TO)\s*[^;]+|ROLE\s+[^;]+)/gi;
    const allowedExts = new Set(['.sql', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);

    for (const file of ctx.files.filter((f) => allowedExts.has(f.ext))) {
      const scanText = file.ext === '.sql' ? stripSqlComments(file.content) : file.content;

      let match: RegExpExecArray | null;
      sessionSetRegex.lastIndex = 0;
      while ((match = sessionSetRegex.exec(scanText)) !== null) {
        const line = getLineNumber(file.content, match.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message:
            'Session-level SET without LOCAL can leak tenant or JWT claims to the next request on pooled connections (PgBouncer/Supavisor).',
          recommendation:
            'Use "SET LOCAL ..." inside an explicit transaction block so context resets automatically at COMMIT/ROLLBACK.',
          snippet: getLineSnippet(file.content, line)
        });
      }

      for (const offset of findNonLocalSetConfigCalls(scanText)) {
        const line = getLineNumber(file.content, offset);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message:
            'set_config(..., false) applies session-wide state that persists across pooled database connections.',
          recommendation:
            'Pass `true` as the third argument (`set_config(key, val, true)`) inside a transaction so state stays transaction-local.',
          snippet: getLineSnippet(file.content, line)
        });
      }
    }

    return findings;
  }
};
