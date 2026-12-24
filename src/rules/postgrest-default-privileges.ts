import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, splitSqlStatements, stripSqlComments } from '../utils/sql.js';

const SAFE_EXPOSED_SCHEMAS = new Set(['public', 'graphql_public']);

function stripTomlComments(toml: string): string {
  const out: string[] = [];
  let inDouble = false;
  let inSingle = false;
  let i = 0;

  while (i < toml.length) {
    const ch = toml[i];
    if (ch === '"' && !inSingle) {
      if (i > 0 && toml[i - 1] === '\\') {
        out.push(ch);
      } else {
        inDouble = !inDouble;
        out.push(ch);
      }
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out.push(ch);
      i++;
      continue;
    }
    if (ch === '#' && !inDouble && !inSingle) {
      while (i < toml.length && toml[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }
    out.push(ch);
    i++;
  }

  return out.join('');
}

function extractApiSection(cleanToml: string): { text: string; offset: number } | null {
  const apiMatch = /^\s*\[api\]\s*$/im.exec(cleanToml);
  if (!apiMatch) return null;
  const start = apiMatch.index + apiMatch[0].length;
  const rest = cleanToml.slice(start);
  const nextSection = /^\s*\[[^\]]+\]\s*$/m.exec(rest);
  const text = nextSection ? rest.slice(0, nextSection.index) : rest;
  return { text, offset: start };
}

export const postgrestDefaultPrivilegesRule: RuleDefinition = {
  id: 'postgrest-default-privileges',
  title: 'Overly Permissive PostgREST Schema or Default Privileges',
  severity: 'medium',
  description:
    'Detects broad default privileges granted to anon/PUBLIC or non-standard schemas exposed in supabase/config.toml.',
  check(ctx: RuleContext): Finding[] {
    const findings: Finding[] = [];

    for (const file of ctx.files.filter((f) => f.ext === '.sql')) {
      const clean = stripSqlComments(file.content);
      const statements = splitSqlStatements(clean);

      for (const stmt of statements) {
        let isBroad = false;

        if (/^ALTER\s+DEFAULT\s+PRIVILEGES\b/i.test(stmt.text)) {
          const grantIdx = stmt.text.search(/\bGRANT\b/i);
          if (grantIdx !== -1) {
            const afterGrant = stmt.text.slice(grantIdx);
            const hasPriv = /\b(?:ALL|SELECT|INSERT|UPDATE|DELETE)\b/i.test(afterGrant);
            const toMatch = /\bTO\s+([\s\S]+)$/i.exec(afterGrant);
            if (hasPriv && toMatch && /\b(?:anon|PUBLIC)\b/i.test(toMatch[1])) {
              isBroad = true;
            }
          }
        } else if (/^GRANT\s+/i.test(stmt.text)) {
          const onMatch = /\s+ON\s+ALL\s+(?:TABLES|VIEWS)\s+IN\s+SCHEMA\s+[a-zA-Z0-9_."`]+\s+TO\s+([\s\S]+)$/i.exec(
            stmt.text
          );
          if (
            onMatch &&
            /\b(?:ALL|SELECT)\b/i.test(stmt.text.slice(0, onMatch.index)) &&
            /\b(?:anon|authenticated|PUBLIC)\b/i.test(onMatch[1])
          ) {
            isBroad = true;
          }
        }

        if (isBroad) {
          const line = getLineNumber(file.content, stmt.offset);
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
    }

    for (const file of ctx.files.filter((f) => f.relativePath.endsWith('config.toml'))) {
      const cleanToml = stripTomlComments(file.content);
      const apiSection = extractApiSection(cleanToml);
      if (!apiSection) continue;

      const schemasMatch = /\bschemas\s*=\s*\[([^\]]*)\]/i.exec(apiSection.text);
      if (schemasMatch) {
        const exposed = schemasMatch[1]
          .split(',')
          .map((s) => s.replace(/["'\s]/g, '').toLowerCase())
          .filter(Boolean);
        const unexpected = exposed.filter((s) => !SAFE_EXPOSED_SCHEMAS.has(s));
        if (unexpected.length > 0) {
          const line = getLineNumber(file.content, apiSection.offset + schemasMatch.index);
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
