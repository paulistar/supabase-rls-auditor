import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet, stripSqlComments } from '../utils/sql.js';

export const publicStorageBucketWriteRule: RuleDefinition = {
  id: 'public-storage-bucket-write',
  title: 'Public Storage Bucket or Anonymous Write Policy',
  severity: 'high',
  description: 'Detects public storage.buckets configurations or policies allowing anonymous INSERT/UPDATE on storage.objects.',
  check(ctx: RuleContext): Finding[] {
    const sqlFiles = ctx.files.filter((f) => f.ext === '.sql');
    const findings: Finding[] = [];

    const publicBucketInsertRegex = /INSERT\s+INTO\s+storage\.buckets\s*\([^)]*\bpublic\b[^)]*\)\s*VALUES\s*\([^)]*\btrue\b[^)]*\)/gi;
    const publicBucketUpdateRegex = /UPDATE\s+storage\.buckets\s+SET\s+[^;]*\bpublic\s*=\s*true/gi;
    const storagePolicyRegex = /CREATE\s+POLICY\s+["`]?([^"`\s]+)["`]?\s+ON\s+storage\.objects([\s\S]*?);/gi;

    for (const file of sqlFiles) {
      const clean = stripSqlComments(file.content);

      for (const regex of [publicBucketInsertRegex, publicBucketUpdateRegex]) {
        let match: RegExpExecArray | null;
        regex.lastIndex = 0;
        while ((match = regex.exec(clean)) !== null) {
          const line = getLineNumber(file.content, match.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: 'Storage bucket is configured with public = true, exposing all objects without signed URLs.',
            recommendation: 'Set public = false on storage.buckets and serve private files using short-lived signed URLs.',
            snippet: getLineSnippet(file.content, line)
          });
        }
      }

      let policyMatch: RegExpExecArray | null;
      storagePolicyRegex.lastIndex = 0;
      while ((policyMatch = storagePolicyRegex.exec(clean)) !== null) {
        const policyName = policyMatch[1];
        const body = policyMatch[2];
        const allowsWrite = /\bFOR\s+(?:INSERT|UPDATE|ALL)\b/i.test(body);
        const targetsAnonOrPublic = /\bTO\s+(?:public|anon)\b/i.test(body) || !/\bTO\s+authenticated\b/i.test(body);
        const lacksAuthCheck = !/\bauth\.(?:uid|role)\s*\(/i.test(body);

        if (allowsWrite && targetsAnonOrPublic && lacksAuthCheck) {
          const line = getLineNumber(file.content, policyMatch.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `Storage policy "${policyName}" on storage.objects permits unauthenticated write operations.`,
            recommendation: 'Restrict storage.objects INSERT/UPDATE policies to authenticated users and verify folder ownership via auth.uid().',
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
