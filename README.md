# supabase-rls-auditor

Zero-config static AppSec auditor for Supabase SQL migrations, Row Level Security (RLS) policies, Next.js client exposures, and webhook endpoints.

## Architecture

```mermaid
flowchart LR
  CLI["CLI / npx supabase-rls-auditor"] --> Scanner["File Scanner (.sql, .ts, .tsx, .env, .toml)"]
  Scanner --> Rules["Pluggable Rule Engine (13 Rules)"]
  Rules --> Table["Table Formatter"]
  Rules --> JSON["JSON Formatter"]
  Rules --> SARIF["SARIF 2.1.0 Formatter"]
  Rules --> Gate["CI Exit Gate (--fail-on)"]
```

## Quick Start

```bash
npx supabase-rls-auditor ./path/to/project
```

### Options

- `--format table|json|sarif` (default: `table`)
- `--fail-on high|medium|low` (default: `high`)

## Built-in Rules

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `missing-rls-enable` | High | Detects `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY` |
| `permissive-using-true` | High | Flags `USING (true)` or `WITH CHECK (true)` policies |
| `missing-tenant-filter` | Medium | Flags policies missing `auth.uid()`, `tenant_id`, or `organization_id` |
| `client-exposed-service-role` | High | Detects privileged service role keys in `'use client'` or `NEXT_PUBLIC_` vars |
| `unsigned-webhook-endpoint` | High | Flags `/api/webhooks` handlers without HMAC or `timingSafeEqual` checks |
| `unindexed-foreign-key` | Low | Detects `*_id` / `REFERENCES` columns without a matching `CREATE INDEX` |
| `public-storage-bucket-write` | High | Flags public `storage.buckets` or anonymous `storage.objects` write policies |
| `view-missing-security-invoker` | High | Detects PostgreSQL 15+ views omitting `WITH (security_invoker = true)` |
| `security-definer-hardening` | High | Flags `SECURITY DEFINER` functions missing `SET search_path`, `REVOKE ... FROM PUBLIC`, or tenant predicate |
| `postgrest-default-privileges` | Medium | Flags broad `GRANT`/`ALTER DEFAULT PRIVILEGES` to `anon`/`PUBLIC` or extra schemas in `supabase/config.toml` |
| `overbroad-42501-grant` | High | Flags `GRANT ALL` / `TRUNCATE` (which bypasses RLS) or `anon` grants on tables without RLS enabled |
| `nextjs-middleware-only-auth` | High | Flags Next.js API Route Handlers and Server Actions querying Supabase without in-handler auth verification |
| `pooled-connection-set-leak` | High | Flags session-scoped `SET` or `set_config(..., false)` calls that leak tenant state across pooled connections |

## Runtime Layer: Pooled-Connection Isolation Probe

Static scans cannot catch pooled-connection session-state leaks (for example, PgBouncer transaction pooling combined with session-level `SET` instead of `SET LOCAL`). Import `runConcurrentTenantIsolationProbe` in your CI integration suite to fire concurrent requests from two tenants and assert zero cross-tenant rows:

```ts
import { runConcurrentTenantIsolationProbe } from 'supabase-rls-auditor';

const result = await runConcurrentTenantIsolationProbe(
  { tenantId: 'tenant-a', fetchRows: () => queryAsTenantA(), extractTenantId: (r) => r.tenant_id },
  { tenantId: 'tenant-b', fetchRows: () => queryAsTenantB(), extractTenantId: (r) => r.tenant_id }
);
if (!result.passed) throw new Error(result.violations.join('\n'));
```

## Development

```bash
npm install
npm test
npm run build
node dist/cli.js tests/fixtures --format table
```

## Acknowledgments

Special thanks to [Thushara Sanjeewa](https://www.linkedin.com/in/thusharadev/) for suggesting rules 8 through 10 (`view-missing-security-invoker`, `security-definer-hardening`, `postgrest-default-privileges`) and the concurrent runtime probe for pooled-connection session-state leaks based on real-world production audits.

## License

MIT
