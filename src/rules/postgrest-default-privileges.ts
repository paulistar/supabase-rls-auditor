import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

const SAFE_EXPOSED_SCHEMAS = new Set(['public', 'graphql_public']);

export const postgrestDefaultPrivilegesRule: RuleDefinition = {
  id: 'postgrest-default-privileges',
  title: 'Overly Permissive PostgREST Schema or Default Privileges',
  severity: 'medium',
  description:
    'Detects broad default privileges granted to anon/PUBLIC or non-standard schemas exposed in supabase/config.toml.',
  check(ctx: RuleContext): Finding[] {
    const findings: Finding[] = [];

    const privRegex =
      /(?:ALTER\s+DEFAULT\s+PRIVILEGES[^;]*?GRANT\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE)[^;]*?\bTO\s+(?:anon|PUBLIC)\b|GRANT\s+(?:ALL|SELECT)\s+ON\s+ALL\s+(?:TABLES|VIEWS)\s+IN\s+SCHEMA\s+[a-zA-Z0-9_."`]+\s+TO\s+(?:anon|PUBLIC)\b)/gi;

    for (const file of ctx.files.filter((f) => f.ext === '.sql')) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = privRegex.exec(clean)) !== null) {
        const line = getLineNumber(file.content, match.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message:
            'Broad GRANT or ALTER DEFAULT PRIVILEGES to anon/PUBLIC can expose newly created tables or views before RLS policies are applied.',
          recommendation:
            'Revoke default privileges from anon/PUBLIC and grant explicit least-privilege access only after enabling RLS.',
          snippet: getLineSnippet(file.content, line)
        });
      }
    }

    for (const file of ctx.files.filter((f) => f.relativePath.endsWith('config.toml'))) {
      const schemasMatch = /schemas\s*=\s*\[([^\]]+)\]/i.exec(file.content);
      if (schemasMatch) {
        const exposed = schemasMatch[1]
          .split(',')
          .map((s) => s.replace(/["'\s]/g, '').toLowerCase())
          .filter(Boolean);
        const unexpected = exposed.filter((s) => !SAFE_EXPOSED_SCHEMAS.has(s));
        if (unexpected.length > 0) {
          const line = getLineNumber(file.content, schemasMatch.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `PostgREST exposes additional schema(s) (${unexpected.join(', ')}) in supabase/config.toml.`,
            recommendation:
              'Keep internal schemas out of PostgREST "schemas" or verify strict RLS and REVOKE ALL FROM anon on every object inside them.',
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
