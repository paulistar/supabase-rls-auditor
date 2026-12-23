import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

export const pooledConnectionSetLeakRule: RuleDefinition = {
  id: 'pooled-connection-set-leak',
  title: 'Session-Scoped SET Context Leak Across Pooled Connections',
  severity: 'high',
  description:
    'Detects non-local SET or set_config(..., false) calls that persist across PgBouncer/Supavisor pooled transactions.',
  check(ctx: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const sessionSetRegex =
      /\bSET\s+(?!LOCAL\b)(?!search_path\b)(?:app\.[a-zA-Z0-9_]+|request\.jwt\.[a-zA-Z0-9_.]+)\s*(?:=|TO)\s*[^;]+/gi;
    const setConfigNonLocalRegex =
      /\bset_config\s*\(\s*['"][^'"]+['"]\s*,\s*[^,]+,\s*false\s*\)/gi;

    for (const file of ctx.files.filter((f) => ['.sql', '.ts', '.tsx', '.js'].includes(f.ext))) {
      const scanText = file.ext === '.sql' ? stripSqlComments(file.content) : file.content;

      let match: RegExpExecArray | null;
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

      while ((match = setConfigNonLocalRegex.exec(scanText)) !== null) {
        const line = getLineNumber(file.content, match.index);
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
