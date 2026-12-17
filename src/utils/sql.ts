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

/**
 * Strips SQL single-line (--) and block comments while preserving newlines
 * so line numbers remain accurate.
 */
export function stripSqlComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, ' '))
    .replace(/--[^\n]*/g, (match) => ' '.repeat(match.length));
}

/**
 * Normalizes a SQL identifier by removing schema prefix and quotes.
 */
export function normalizeTableName(raw: string): string {
  const cleaned = raw.replace(/["`]/g, '').trim().toLowerCase();
  const parts = cleaned.split('.');
  return parts[parts.length - 1] ?? cleaned;
}

/**
 * Extracts a single trimmed line snippet at a given 1-based line number.
 */
export function getLineSnippet(content: string, lineNumber: number): string {
  const lines = content.split(/\r?\n/);
  const line = lines[lineNumber - 1] ?? '';
  return line.trim().slice(0, 120);
}
