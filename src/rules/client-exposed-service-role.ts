import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet } from '../utils/sql.js';

const SERVICE_ROLE_KEY_NAME = ['SUPABASE', 'SERVICE', 'ROLE', 'KEY'].join('_');
const SERVICE_ROLE_REGEX = new RegExp(`\\b${SERVICE_ROLE_KEY_NAME}\\b`, 'g');
const NEXT_PUBLIC_SERVICE_ROLE_REGEX = /\bNEXT_PUBLIC_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY)\b/g;

export const clientExposedServiceRoleRule: RuleDefinition = {
  id: 'client-exposed-service-role',
  title: 'Client-Side Exposure of Service Role Key',
  severity: 'high',
  description: 'Detects admin service role keys referenced in Next.js client components or NEXT_PUBLIC_ environment variables.',
  check(ctx: RuleContext): Finding[] {
    const codeExts = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.env']);
    const findings: Finding[] = [];

    for (const file of ctx.files) {
      const isEnvFile = file.relativePath.toLowerCase().includes('.env');
      if (!codeExts.has(file.ext) && !isEnvFile) {
        continue;
      }

      const isClientComponent = /^\s*['"]use client['"]\s*;?/m.test(file.content);
      const isClientPath = /(?:^|\/)(?:components|client|browser)\//i.test(file.relativePath);

      let match: RegExpExecArray | null;
      NEXT_PUBLIC_SERVICE_ROLE_REGEX.lastIndex = 0;
      while ((match = NEXT_PUBLIC_SERVICE_ROLE_REGEX.exec(file.content)) !== null) {
        const line = getLineNumber(file.content, match.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message: `Privileged credential "${match[0]}" is exposed via NEXT_PUBLIC_ prefix and will be bundled to browsers.`,
          recommendation: 'Remove the NEXT_PUBLIC_ prefix and use this key strictly in server-side routes or Edge Functions.',
          snippet: getLineSnippet(file.content, line)
        });
      }

      if (isClientComponent || isClientPath) {
        SERVICE_ROLE_REGEX.lastIndex = 0;
        while ((match = SERVICE_ROLE_REGEX.exec(file.content)) !== null) {
          const line = getLineNumber(file.content, match.index);
          findings.push({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            file: file.relativePath,
            line,
            message: `Admin service role key referenced inside client-side file "${file.relativePath}".`,
            recommendation: 'Move privileged database operations to a server-only API route or Server Action using the anon key on clients.',
            snippet: getLineSnippet(file.content, line)
          });
        }
      }
    }

    return findings;
  }
};
