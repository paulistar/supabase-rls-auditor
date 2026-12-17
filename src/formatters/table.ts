import { AuditReport } from '../types.js';

function pad(text: string, width: number): string {
  if (text.length > width) return text.slice(0, width - 3) + '...';
  return text + ' '.repeat(width - text.length);
}

export function formatTable(report: AuditReport): string {
  if (report.findings.length === 0) {
    return `PASS: 0 security findings across ${report.summary.filesScanned} scanned files.`;
  }

  const sevW = 8;
  const ruleW = 30;
  const locW = 36;
  const msgW = 54;

  const divider = `+${'-'.repeat(sevW + 2)}+${'-'.repeat(ruleW + 2)}+${'-'.repeat(locW + 2)}+${'-'.repeat(msgW + 2)}+`;
  const header = `| ${pad('SEVERITY', sevW)} | ${pad('RULE', ruleW)} | ${pad('LOCATION', locW)} | ${pad('MESSAGE', msgW)} |`;

  const rows = report.findings.map((f) => {
    const loc = `${f.file}:${f.line}`;
    return `| ${pad(f.severity.toUpperCase(), sevW)} | ${pad(f.ruleId, ruleW)} | ${pad(loc, locW)} | ${pad(f.message, msgW)} |`;
  });

  const summaryLine = `Summary: ${report.summary.total} findings (high: ${report.summary.high}, medium: ${report.summary.medium}, low: ${report.summary.low}) across ${report.summary.filesScanned} files.`;

  return [divider, header, divider, ...rows, divider, '', summaryLine].join('\n');
}
