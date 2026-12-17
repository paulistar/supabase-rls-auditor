import { ALL_RULES } from '../rules/index.js';
import { AuditReport, Severity } from '../types.js';

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatSarif(report: AuditReport): string {
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'supabase-rls-auditor',
            version: '1.0.0',
            informationUri: 'https://github.com/paulistar/supabase-rls-auditor',
            rules: ALL_RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              defaultConfiguration: {
                level: toSarifLevel(r.severity)
              }
            }))
          }
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.message} Recommendation: ${f.recommendation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}
