import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

export const viewMissingSecurityInvokerRule: RuleDefinition = {
  id: 'view-missing-security-invoker',
  title: 'View Missing security_invoker = true',
  severity: 'high',
  description:
    'Detects PostgreSQL views created without WITH (security_invoker = true), which execute as the view owner and bypass underlying RLS policies.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const findings: Finding[] = [];
    const viewRegex =
      /CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+([a-zA-Z0-9_."`]+)([\s\S]*?)\bAS\b/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = viewRegex.exec(clean)) !== null) {
        const viewName = match[1];
        const optionsPart = match[2] ?? '';
        const hasInvoker = /security_invoker\s*=\s*(?:true|on|1)/i.test(optionsPart);
        if (!hasInvoker) {
          const line = getLineNumber(file.content, match.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `View "${viewName}" omits WITH (security_invoker = true) and will bypass RLS when queried by non-owner roles.`,
            recommendation: `Recreate "${viewName}" using CREATE OR REPLACE VIEW ${viewName} WITH (security_invoker = true) AS ... (PostgreSQL 15+).`,
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
