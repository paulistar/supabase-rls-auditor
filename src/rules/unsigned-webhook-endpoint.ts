import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet } from '../utils/sql.js';

export const unsignedWebhookEndpointRule: RuleDefinition = {
  id: 'unsigned-webhook-endpoint',
  title: 'Unsigned Webhook Endpoint',
  severity: 'high',
  description: 'Detects /api/webhooks handlers without HMAC, signature, or timingSafeEqual verification.',
  check(ctx: RuleContext): Finding[] {
    const codeExts = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs']);
    const findings: Finding[] = [];

    const webhookPathPattern = /(?:^|\/)api\/webhooks?(?:\/|$)/i;
    const handlerPattern = /(?:export\s+(?:async\s+)?function\s+(?:POST|PUT|default)|router\.post\s*\(|app\.post\s*\()/;
    const verificationPattern = /\b(timingSafeEqual|createHmac|constructEvent|verifyWebhook|svix|x-signature|x-hub-signature|stripe-signature|webhook-signature)\b/i;

    for (const file of ctx.files) {
      if (!codeExts.has(file.ext)) continue;
      const normalizedPath = file.relativePath.replace(/\\/g, '/');
      if (!webhookPathPattern.test(normalizedPath)) continue;

      const handlerMatch = handlerPattern.exec(file.content);
      if (!handlerMatch) continue;

      if (!verificationPattern.test(file.content)) {
        const line = getLineNumber(file.content, handlerMatch.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message: `Webhook handler in "${normalizedPath}" processes requests without cryptographic signature verification.`,
          recommendation: 'Verify the request signature using crypto.createHmac and crypto.timingSafeEqual before parsing payloads.',
          snippet: getLineSnippet(file.content, line)
        });
      }
    }

    return findings;
  }
};
