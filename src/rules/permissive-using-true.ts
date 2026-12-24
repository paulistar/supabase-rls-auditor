import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

export const permissiveUsingTrueRule: RuleDefinition = {
  id: 'permissive-using-true',
  title: 'Overly Permissive RLS Policy (USING true / WITH CHECK true)',
  severity: 'high',
  description: 'Detects CREATE POLICY statements using USING (true) or WITH CHECK (true) that bypass access control.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const findings: Finding[] = [];

    const policyRegex = /CREATE\s+POLICY\s+(?:"([^"]+)"|`([^`]+)`|([^\s]+))\s+ON\s+([a-zA-Z0-9_."`]+)([\s\S]*?);/gi;
    const permissiveClauseRegex =
      /(?:USING|WITH\s+CHECK)\s*\((?:\s*\(*\s*(?:true|1\s*=\s*1)\s*\)*\s*|[\s\S]*?\bOR\s+\(*\s*(?:true|1\s*=\s*1)\b[\s\S]*?|\s*\(*\s*(?:true|1\s*=\s*1)\s*\)*\s+OR\b[\s\S]*?)\)/i;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);
      let match: RegExpExecArray | null;
      while ((match = policyRegex.exec(clean)) !== null) {
        const policyName = match[1] ?? match[2] ?? match[3];
        const tableName = match[4];
        const body = match[5];
        const clauseMatch = permissiveClauseRegex.exec(body);
        if (clauseMatch) {
          const offset = match.index + match[0].indexOf(clauseMatch[0]);
          const line = getLineNumber(file.content, offset);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `Policy "${policyName}" on "${tableName}" uses "${clauseMatch[0].replace(/\s+/g, ' ')}" which allows unrestricted access.`,
            recommendation: 'Replace true with an explicit tenant or user ownership check such as auth.uid() = user_id.',
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
