# supabase-rls-auditor

Zero-config static AppSec auditor for Supabase SQL migrations, Row Level Security (RLS) policies, Next.js client exposures, and webhook endpoints.

## Architecture

```mermaid
flowchart LR
  CLI["CLI / npx supabase-rls-auditor"] --> Scanner["File Scanner (.sql, .ts, .tsx, .env)"]
  Scanner --> Rules["Pluggable Rule Engine (7 Rules)"]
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

## Development

```bash
npm install
npm test
npm run build
node dist/cli.js tests/fixtures --format table
```

## License

MIT
