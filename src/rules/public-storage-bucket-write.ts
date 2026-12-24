import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, splitSqlStatements, stripSqlComments } from '../utils/sql.js';

function splitCsvTopLevel(text: string): string[] {
  const items: string[] = [];
  let start = 0;
  let depth = 0;
  let i = 0;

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
    else if (ch === ')' && depth > 0) depth--;
    else if (ch === ',' && depth === 0) {
      items.push(text.slice(start, i).trim());
      start = i + 1;
    }
    i++;
  }
  items.push(text.slice(start).trim());
  return items;
}

function parseParenthesizedTuples(valuesClause: string): string[][] {
  const tuples: string[][] = [];
  let i = 0;
  const len = valuesClause.length;

  while (i < len) {
    if (valuesClause[i] === '(') {
      const start = i + 1;
      let depth = 1;
      i++;
      while (i < len && depth > 0) {
        const ch = valuesClause[i];
        if (ch === "'") {
          i++;
          while (i < len) {
            if (valuesClause[i] === "'") {
              if (valuesClause[i + 1] === "'") {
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
        else if (ch === ')') depth--;
        i++;
      }
      const inner = valuesClause.slice(start, i - 1);
      tuples.push(splitCsvTopLevel(inner));
    } else {
      i++;
    }
  }
  return tuples;
}

export const publicStorageBucketWriteRule: RuleDefinition = {
  id: 'public-storage-bucket-write',
  title: 'Public Storage Bucket or Anonymous Write Policy',
  severity: 'high',
  description:
    'Detects public storage.buckets configurations or policies allowing anonymous INSERT/UPDATE on storage.objects.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const findings: Finding[] = [];

    const insertBucketPrefix = /^INSERT\s+INTO\s+(?:storage\.buckets|"storage"\."buckets")\s*\(([^)]+)\)\s*VALUES\s*([\s\S]+)$/i;
    const updateBucketRegex = /^UPDATE\s+(?:storage\.buckets|"storage"\."buckets")\s+SET\s+[\s\S]*\bpublic\s*=\s*true\b/i;
    const storagePolicyRegex =
      /^CREATE\s+POLICY\s+(?:"([^"]+)"|`([^`]+)`|([^\s]+))\s+ON\s+(?:storage\.objects|"storage"\."objects")([\s\S]*)$/i;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      const statements = splitSqlStatements(clean);

      for (const stmt of statements) {
        const insMatch = insertBucketPrefix.exec(stmt.text);
        if (insMatch) {
          const cols = insMatch[1]
            .split(',')
            .map((c) => c.replace(/["`\s]/g, '').toLowerCase());
          const publicIdx = cols.indexOf('public');
          if (publicIdx !== -1) {
            const tuples = parseParenthesizedTuples(insMatch[2]);
            const hasPublicTrue = tuples.some(
              (t) => publicIdx < t.length && /^true$/i.test(t[publicIdx].trim())
            );
            if (hasPublicTrue) {
              const line = getLineNumber(file.content, stmt.offset);
              findings.push({
                ruleId: this.id,
                title: this.title,
                severity: this.severity,
                file: file.relativePath,
                line,
                message:
                  'Storage bucket is configured with public = true, exposing all objects without signed URLs.',
                recommendation:
                  'Set public = false on storage.buckets and serve private files using short-lived signed URLs.',
                snippet: getLineSnippet(file.content, line)
              });
            }
          }
          continue;
        }

        if (updateBucketRegex.test(stmt.text)) {
          const line = getLineNumber(file.content, stmt.offset);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message:
              'Storage bucket is configured with public = true, exposing all objects without signed URLs.',
            recommendation:
              'Set public = false on storage.buckets and serve private files using short-lived signed URLs.',
            snippet: getLineSnippet(file.content, line)
          });
          continue;
        }

        const policyMatch = storagePolicyRegex.exec(stmt.text);
        if (policyMatch) {
          const policyName = policyMatch[1] ?? policyMatch[2] ?? policyMatch[3];
          const body = policyMatch[4];
          const allowsWrite = !/\bFOR\s+SELECT\b/i.test(body);
          const targetsAnonOrPublic =
            /\bTO\s+(?:public|anon)\b/i.test(body) || !/\bTO\s+authenticated\b/i.test(body);
          const lacksAuthCheck = !/\bauth\.(?:uid|role)\s*\(/i.test(body);

          if (allowsWrite && targetsAnonOrPublic && lacksAuthCheck) {
            const line = getLineNumber(file.content, stmt.offset);
            findings.push({
              ruleId: this.id,
              title: this.title,
              severity: this.severity,
              file: file.relativePath,
              line,
              message: `Storage policy "${policyName}" on storage.objects permits unauthenticated write operations.`,
              recommendation:
                'Restrict storage.objects INSERT/UPDATE policies to authenticated users and verify folder ownership via auth.uid().',
              snippet: getLineSnippet(file.content, line)
            });
          }
        }
      }
    }

    return findings;
  }
};
