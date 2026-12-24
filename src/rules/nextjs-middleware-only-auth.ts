import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet } from '../utils/sql.js';

const DATA_QUERY_REGEX = /(?<!\b(?:Array|Buffer|Uint8Array|Int8Array|Uint16Array|Uint32Array|Float64Array|Object))\.(?:from|rpc)\s*\(/;
const SUPABASE_REF_REGEX = /(?:\bsupabase\b|createServerClient|createRouteHandlerClient|createClient)/i;
const AUTH_CHECK_REGEX =
  /\b(?:auth\.getUser|getServerSession|currentUser|verifyToken|verifyHmac|verifyWebhook|timingSafeEqual)\b/;

export const nextjsMiddlewareOnlyAuthRule: RuleDefinition = {
  id: 'nextjs-middleware-only-auth',
  title: 'Next.js Data Access Missing In-Handler Auth Verification',
  severity: 'high',
  description:
    'Detects Next.js App Router API routes or Server Actions querying Supabase without verifying user identity at the data-access boundary.',
  check(ctx: RuleContext): Finding[] {
    const hasMiddleware = ctx.files.some((f) =>
      /(?:^|\/)middleware\.(?:ts|tsx|js|jsx)$/i.test(f.relativePath)
    );
    const findings: Finding[] = [];

    for (const file of ctx.files) {
      if (!['.ts', '.tsx', '.js', '.jsx'].includes(file.ext)) {
        continue;
      }

      const normalizedPath = file.relativePath.replace(/\\/g, '/');
      if (/(?:^|\/)api\/webhooks?(?:\/|$)/i.test(normalizedPath)) {
        continue;
      }

      const isApiRoute = /(?:^|\/)app\/api\/.+\/route\.(?:ts|tsx|js|jsx)$/i.test(normalizedPath);
      const isServerAction = /^\s*['"]use server['"]\s*;?/m.test(file.content);

      if (!isApiRoute && !isServerAction) {
        continue;
      }

      if (!SUPABASE_REF_REGEX.test(file.content)) {
        continue;
      }

      const queryMatch = DATA_QUERY_REGEX.exec(file.content);
      if (!queryMatch) {
        continue;
      }

      if (!AUTH_CHECK_REGEX.test(file.content)) {
        const line = getLineNumber(file.content, queryMatch.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message: hasMiddleware
            ? 'Supabase query in Next.js Route Handler or Server Action lacks in-handler authentication verification while middleware.ts is present (relying on middleware alone risks bypasses like CVE-2025-29927).'
            : 'Supabase query in Next.js Route Handler or Server Action lacks in-handler authentication verification at the data-access boundary.',
          recommendation:
            'Call `await supabase.auth.getUser()` (or verify a signed session token) inside the handler/Server Action before querying or mutating data.',
          snippet: getLineSnippet(file.content, line)
        });
      }
    }

    return findings;
  }
};
