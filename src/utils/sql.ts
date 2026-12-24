export interface SqlStatement {
  text: string;
  offset: number;
}

/**
 * Returns the 1-based line number for a character offset in text.
 */
export function getLineNumber(content: string, index: number): number {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
    }
  }
  return line;
}

function matchDollarTag(sql: string, pos: number): string | null {
  if (sql.charCodeAt(pos) !== 36) return null; // '$'
  const len = sql.length;
  let i = pos + 1;
  if (i < len && sql.charCodeAt(i) === 36) {
    return '$$';
  }
  if (i < len) {
    const first = sql.charCodeAt(i);
    const isAlpha = (first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first === 95;
    if (!isAlpha) return null;
    i++;
    while (i < len) {
      const c = sql.charCodeAt(i);
      const isIdent =
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 95;
      if (c === 36) {
        return sql.slice(pos, i + 1);
      }
      if (!isIdent) return null;
      i++;
    }
  }
  return null;
}

/**
 * Strips SQL single-line (--) and nested block comments (/* ... *\/) in O(N) time
 * while preserving string literals ('...'), quoted identifiers ("..."),
 * dollar-quoted blocks ($tag$...$tag$), and newlines for accurate line numbers.
 */
export function stripSqlComments(sql: string): string {
  const len = sql.length;
  const out: string[] = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : '';

    // Single-quoted string literal ('...') with '' escape
    if (ch === "'") {
      out[i] = ch;
      i++;
      while (i < len) {
        out[i] = sql[i];
        if (sql[i] === "'") {
          if (i + 1 < len && sql[i + 1] === "'") {
            i++;
            out[i] = sql[i];
            i++;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Double-quoted identifier ("...") with "" escape
    if (ch === '"') {
      out[i] = ch;
      i++;
      while (i < len) {
        out[i] = sql[i];
        if (sql[i] === '"') {
          if (i + 1 < len && sql[i + 1] === '"') {
            i++;
            out[i] = sql[i];
            i++;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Dollar-quoted block ($tag$...$tag$)
    if (ch === '$') {
      const tag = matchDollarTag(sql, i);
      if (tag !== null) {
        const closeIdx = sql.indexOf(tag, i + tag.length);
        const endIdx = closeIdx === -1 ? len : closeIdx + tag.length;
        for (let k = i; k < endIdx; k++) {
          out[k] = sql[k];
        }
        i = endIdx;
        continue;
      }
    }

    // Single-line comment (-- ...)
    if (ch === '-' && next === '-') {
      while (i < len && sql[i] !== '\n') {
        out[i] = ' ';
        i++;
      }
      continue;
    }

    // Nested PostgreSQL block comment (/* ... */)
    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      let depth = 1;
      while (i < len && depth > 0) {
        if (sql[i] === '/' && i + 1 < len && sql[i + 1] === '*') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          depth++;
        } else if (sql[i] === '*' && i + 1 < len && sql[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          depth--;
        } else {
          out[i] = sql[i] === '\n' ? '\n' : ' ';
          i++;
        }
      }
      continue;
    }

    out[i] = ch;
    i++;
  }

  return out.join('');
}

/**
 * Splits comment-stripped SQL into top-level statements delimited by semicolons
 * in O(N) time, ignoring semicolons inside quotes or dollar-quoted bodies.
 */
export function splitSqlStatements(cleanSql: string): SqlStatement[] {
  const statements: SqlStatement[] = [];
  const len = cleanSql.length;
  let start = 0;
  let i = 0;

  const pushSlice = (rawStart: number, rawEnd: number) => {
    let s = rawStart;
    while (s < rawEnd && /\s/.test(cleanSql[s])) {
      s++;
    }
    let e = rawEnd;
    while (e > s && /\s/.test(cleanSql[e - 1])) {
      e--;
    }
    if (e > s) {
      statements.push({ text: cleanSql.slice(s, e), offset: s });
    }
  };

  while (i < len) {
    const ch = cleanSql[i];

    if (ch === "'") {
      i++;
      while (i < len) {
        if (cleanSql[i] === "'") {
          if (i + 1 < len && cleanSql[i + 1] === "'") {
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
      while (i < len) {
        if (cleanSql[i] === '"') {
          if (i + 1 < len && cleanSql[i + 1] === '"') {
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

    if (ch === '$') {
      const tag = matchDollarTag(cleanSql, i);
      if (tag !== null) {
        const closeIdx = cleanSql.indexOf(tag, i + tag.length);
        i = closeIdx === -1 ? len : closeIdx + tag.length;
        continue;
      }
    }

    if (ch === ';') {
      pushSlice(start, i);
      i++;
      start = i;
      continue;
    }

    i++;
  }

  if (start < len) {
    pushSlice(start, len);
  }

  return statements;
}

/**
 * Normalizes a SQL identifier while preserving schema qualification.
 * Unqualified identifiers default to the provided schema ("public").
 */
export function normalizeTableName(raw: string, defaultSchema = 'public'): string {
  const parts = raw
    .trim()
    .split('.')
    .map((p) => p.replace(/["`]/g, '').trim().toLowerCase())
    .filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  }
  return `${defaultSchema}.${parts[0] ?? ''}`;
}

/**
 * Extracts a single trimmed line snippet at a given 1-based line number.
 */
export function getLineSnippet(content: string, lineNumber: number): string {
  const lines = content.split(/\r?\n/);
  const line = lines[lineNumber - 1] ?? '';
  return line.trim().slice(0, 120);
}
