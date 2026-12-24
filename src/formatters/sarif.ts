import { ALL_RULES } from '../rules/index.js';
import { AuditReport, RuleDefinition, Severity } from '../types.js';

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function encodeSarifUri(filePath: string): string {
  return filePath
    .replace(/\\/g, '/')
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

export function formatSarif(report: AuditReport, rules: RuleDefinition[] = ALL_RULES): string {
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
            rules: rules.map((r) => ({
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
                artifactLocation: {
                  uri: encodeSarifUri(f.file),
                  uriBaseId: '%SRCROOT%'
                },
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
