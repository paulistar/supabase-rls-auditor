import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, normalizeTableName, stripSqlComments } from '../utils/sql.js';

export const overbroad42501GrantRule: RuleDefinition = {
  id: 'overbroad-42501-grant',
  title: 'Overbroad 42501 Grant Repair or Missing RLS on Granted Table',
  severity: 'high',
  description:
    'Detects GRANT ALL / TRUNCATE to anon/authenticated/PUBLIC or Data API grants to anon on tables without RLS enabled.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const enabledTables = new Set<string>();
    const createdTables = new Set<string>();

    const enableRegex = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_."`]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
    const createRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."`]+)/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let m: RegExpExecArray | null;
      while ((m = enableRegex.exec(clean)) !== null) {
        enabledTables.add(normalizeTableName(m[1]));
      }
      while ((m = createRegex.exec(clean)) !== null) {
        createdTables.add(normalizeTableName(m[1]));
      }
    }

    const findings: Finding[] = [];
    const grantAllOrTruncateRegex =
      /GRANT\s+(?:ALL(?:\s+PRIVILEGES)?|[^;]*?\bTRUNCATE\b[^;]*?)\s+ON\s+(?:TABLE\s+)?([a-zA-Z0-9_."`]+)\s+TO\s+[^;]*?\b(anon|authenticated|PUBLIC)\b/gi;
    const anonTableGrantRegex =
      /GRANT\s+(?:SELECT|INSERT|UPDATE|DELETE)\b[^;]*?\s+ON\s+(?:TABLE\s+)?([a-zA-Z0-9_."`]+)\s+TO\s+[^;]*?\banon\b/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);

      let match: RegExpExecArray | null;
      while ((match = grantAllOrTruncateRegex.exec(clean)) !== null) {
        const tableName = match[1];
        const role = match[2];
        const line = getLineNumber(file.content, match.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message: `Overbroad GRANT ALL/TRUNCATE on "${tableName}" to "${role}". TRUNCATE bypasses PostgreSQL Row Level Security completely.`,
          recommendation:
            'Replace GRANT ALL with least-privilege "GRANT SELECT, INSERT, UPDATE, DELETE" to authenticated only after enabling RLS and per-command policies.',
          snippet: getLineSnippet(file.content, line)
        });
      }

      while ((match = anonTableGrantRegex.exec(clean)) !== null) {
        const rawTable = match[1];
        const normalized = normalizeTableName(rawTable);
        if (createdTables.has(normalized) && !enabledTables.has(normalized)) {
          const line = getLineNumber(file.content, match.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `Table "${rawTable}" grants Data API privileges to "anon" without Row Level Security enabled.`,
            recommendation: `Enable RLS ("ALTER TABLE ${rawTable} ENABLE ROW LEVEL SECURITY;") and add explicit policies before granting privileges to anon.`,
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
