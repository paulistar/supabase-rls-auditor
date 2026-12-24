import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, normalizeTableName, stripSqlComments } from '../utils/sql.js';

export const missingRlsEnableRule: RuleDefinition = {
  id: 'missing-rls-enable',
  title: 'Missing Row Level Security (RLS) Enablement',
  severity: 'high',
  description: 'Detects CREATE TABLE statements without a matching ALTER TABLE ... ENABLE ROW LEVEL SECURITY.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const enabledTables = new Set<string>();

    const enableRegex = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."`]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = enableRegex.exec(clean)) !== null) {
        enabledTables.add(normalizeTableName(match[1]));
      }
    }

    const findings: Finding[] = [];
    const createTableRegex = /CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."`]+)/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = createTableRegex.exec(clean)) !== null) {
        const rawName = match[1];
        const normalized = normalizeTableName(rawName);
        if (!enabledTables.has(normalized)) {
          const line = getLineNumber(file.content, match.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `Table "${rawName}" is created without enabling Row Level Security.`,
            recommendation: `Add "ALTER TABLE ${rawName} ENABLE ROW LEVEL SECURITY;" in your migration.`,
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
