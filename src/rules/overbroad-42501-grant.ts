import { Finding, RuleContext, RuleDefinition } from '../types.js';
import {
  getLineNumber,
  getLineSnippet,
  normalizeTableName,
  splitSqlStatements,
  stripSqlComments
} from '../utils/sql.js';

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

    const enableRegex =
      /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."`]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
    const createRegex = /CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."`]+)/gi;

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

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      const statements = splitSqlStatements(clean);

      for (const stmt of statements) {
        const grantMatch = /^GRANT\s+/i.exec(stmt.text);
        if (!grantMatch) continue;

        const afterGrant = stmt.text.slice(grantMatch[0].length);
        const onMatch = /\s+ON\s+/i.exec(afterGrant);
        if (!onMatch) continue;

        const privs = afterGrant.slice(0, onMatch.index);
        const afterOn = afterGrant.slice(onMatch.index + onMatch[0].length);
        const toMatch = /\s+TO\s+/i.exec(afterOn);
        if (!toMatch) continue;

        const targetPart = afterOn.slice(0, toMatch.index).trim();
        const rolesPart = afterOn.slice(toMatch.index + toMatch[0].length);

        const roleMatch = /\b(anon|authenticated|PUBLIC)\b/i.exec(rolesPart);
        const hasAnon = /\banon\b/i.test(rolesPart);
        const hasAllOrTruncate = /\b(?:ALL(?:\s+PRIVILEGES)?|TRUNCATE)\b/i.test(privs);
        const hasDataApiPriv = /\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(privs);

        const isAllInSchema = /^ALL\s+(?:TABLES|VIEWS)\s+IN\s+SCHEMA\s+([a-zA-Z0-9_."`]+)/i.exec(targetPart);
        if (isAllInSchema) {
          if (hasAllOrTruncate && roleMatch) {
            const line = getLineNumber(file.content, stmt.offset);
            findings.push({
              ruleId: this.id,
              title: this.title,
              severity: this.severity,
              file: file.relativePath,
              line,
              message: `Overbroad GRANT ALL/TRUNCATE on ALL TABLES/VIEWS in schema "${isAllInSchema[1]}" to "${roleMatch[1]}".`,
              recommendation:
                'Replace GRANT ALL with least-privilege "GRANT SELECT, INSERT, UPDATE, DELETE" on specific tables after enabling RLS and per-command policies.',
              snippet: getLineSnippet(file.content, line)
            });
          }
          continue;
        }

        const cleanedTarget = targetPart.replace(/^TABLE\s+/i, '').trim();
        const tableNames = cleanedTarget
          .split(',')
          .map((t) => t.trim())
          .filter((t) => /^[a-zA-Z0-9_."`]+$/.test(t));

        for (const rawTable of tableNames) {
          if (hasAllOrTruncate && roleMatch) {
            const line = getLineNumber(file.content, stmt.offset);
            findings.push({
              ruleId: this.id,
              title: this.title,
              severity: this.severity,
              file: file.relativePath,
              line,
              message: `Overbroad GRANT ALL/TRUNCATE on "${rawTable}" to "${roleMatch[1]}". TRUNCATE bypasses PostgreSQL Row Level Security completely.`,
              recommendation:
                'Replace GRANT ALL with least-privilege "GRANT SELECT, INSERT, UPDATE, DELETE" to authenticated only after enabling RLS and per-command policies.',
              snippet: getLineSnippet(file.content, line)
            });
          } else if (hasDataApiPriv && hasAnon) {
            const normalized = normalizeTableName(rawTable);
            if (createdTables.has(normalized) && !enabledTables.has(normalized)) {
              const line = getLineNumber(file.content, stmt.offset);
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
      }
    }

    return findings;
  }
};
