import { Finding, RuleContext, RuleDefinition } from '../types.js';
import { getLineNumber, getLineSnippet } from '../utils/sql.js';

function stripJsComments(code: string): string {
  const len = code.length;
  const out: string[] = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = code[i];
    const next = i + 1 < len ? code[i + 1] : '';

    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out[i] = ch;
      i++;
      while (i < len) {
        out[i] = code[i];
        if (code[i] === '\\' && i + 1 < len) {
          i++;
          out[i] = code[i];
          i++;
          continue;
        }
        if (code[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '/') {
      while (i < len && code[i] !== '\n') {
        out[i] = ' ';
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (code[i] === '*' && i + 1 < len && code[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = code[i] === '\n' ? '\n' : ' ';
        i++;
      }
      continue;
    }

    out[i] = ch;
    i++;
  }

  return out.join('');
}

export const unsignedWebhookEndpointRule: RuleDefinition = {
  id: 'unsigned-webhook-endpoint',
  title: 'Unsigned Webhook Endpoint',
  severity: 'high',
  description: 'Detects /api/webhooks handlers without HMAC, signature, or timingSafeEqual verification.',
  check(ctx: RuleContext): Finding[] {
    const codeExts = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
    const findings: Finding[] = [];

    const webhookPathPattern = /(?:^|\/)api\/webhooks?(?:\/|$)/i;
    const handlerPattern =
      /(?:export\s+(?:async\s+)?function\s+(?:POST|PUT|default)|export\s+const\s+(?:POST|PUT)\s*=|router\.post\s*\(|app\.post\s*\()/;
    const verificationPattern =
      /\b(timingSafeEqual|createHmac|constructEvent|verifyWebhook|Webhook)\b/i;

    for (const file of ctx.files) {
      if (!codeExts.has(file.ext)) continue;
      const normalizedPath = file.relativePath.replace(/\\/g, '/');
      if (!webhookPathPattern.test(normalizedPath)) continue;

      const cleanCode = stripJsComments(file.content);
      const handlerMatch = handlerPattern.exec(cleanCode);
      if (!handlerMatch) continue;

      if (!verificationPattern.test(cleanCode)) {
        const line = getLineNumber(file.content, handlerMatch.index);
        findings.push({
          ruleId: this.id,
          title: this.title,
          severity: this.severity,
          file: file.relativePath,
          line,
          message: `Webhook handler in "${normalizedPath}" processes requests without cryptographic signature verification.`,
          recommendation:
            'Verify the request signature using crypto.createHmac and crypto.timingSafeEqual before parsing payloads.',
          snippet: getLineSnippet(file.content, line)
        });
      }
    }

    return findings;
  }
};
