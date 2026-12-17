import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, normalizeTableName, stripSqlComments } from '../utils/sql.js';

export const unindexedForeignKeyRule: RuleDefinition = {
  id: 'unindexed-foreign-key',
  title: 'Unindexed Foreign Key Column',
  severity: 'low',
  description: 'Detects *_id or REFERENCES foreign key columns without a corresponding CREATE INDEX.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const indexedColumns = new Set<string>();

    const indexRegex = /CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[a-zA-Z0-9_."`]+\s+ON\s+([a-zA-Z0-9_."`]+)\s*(?:USING\s+[a-zA-Z0-9_]+\s*)?\(([^)]+)\)/gi;
    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = indexRegex.exec(clean)) !== null) {
        const table = normalizeTableName(match[1]);
        const cols = match[2].split(',').map((c) => c.replace(/["`\s]/g, '').toLowerCase());
        for (const col of cols) {
          if (col) {
            indexedColumns.add(`${table}.${col}`);
          }
        }
      }
    }

    const findings: Finding[] = [];
    const tableBlockRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."`]+)\s*\(([\s\S]*?)\)\s*;/gi;
    const fkColumnRegex = /^\s*["`]?([a-zA-Z0-9_]+)["`]?\s+[a-zA-Z0-9_()]*(?:[^,\n]*\bREFERENCES\b[^,\n]*|[^,\n]*)/gim;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let tableMatch: RegExpExecArray | null;
      while ((tableMatch = tableBlockRegex.exec(clean)) !== null) {
        const rawTable = tableMatch[1];
        const table = normalizeTableName(rawTable);
        const body = tableMatch[2];
        const bodyStart = tableMatch.index + tableMatch[0].indexOf(body);

        let colMatch: RegExpExecArray | null;
        fkColumnRegex.lastIndex = 0;
        while ((colMatch = fkColumnRegex.exec(body)) !== null) {
          const lineText = colMatch[0];
          const colName = colMatch[1].toLowerCase();

          if (
            colName === 'constraint' ||
            colName === 'primary' ||
            colName === 'unique' ||
            colName === 'foreign' ||
            colName === 'check' ||
            /\bPRIMARY\s+KEY\b/i.test(lineText) ||
            /\bUNIQUE\b/i.test(lineText)
          ) {
            continue;
          }

          const isFk = /\bREFERENCES\b/i.test(lineText) || colName.endsWith('_id');
          if (!isFk) continue;

          if (!indexedColumns.has(`${table}.${colName}`)) {
            const line = getLineNumber(file.content, bodyStart + colMatch.index);
            findings.push({
              ruleId: this.id,
              title: this.title,
              severity: this.severity,
              file: file.relativePath,
              line,
              message: `Foreign key column "${colName}" on table "${rawTable}" has no corresponding index.`,
              recommendation: `Add "CREATE INDEX idx_${table}_${colName} ON ${rawTable} (${colName});" to avoid slow joins and RLS lookups.`,
              snippet: getLineSnippet(file.content, line)
            });
          }
        }
      }
    }

    return findings;
  }
};
