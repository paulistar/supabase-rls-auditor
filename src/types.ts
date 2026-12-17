export type Severity = 'high' | 'medium' | 'low';

export type OutputFormat = 'table' | 'json' | 'sarif';

export interface ProjectFile {
  path: string;
  relativePath: string;
  content: string;
  ext: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  message: string;
  recommendation: string;
  snippet?: string;
}

export interface RuleContext {
  rootDir: string;
  files: ProjectFile[];
}

export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  check: (ctx: RuleContext) => Finding[];
}

export interface AuditSummary {
  total: number;
  high: number;
  medium: number;
  low: number;
  filesScanned: number;
}

export interface AuditReport {
  summary: AuditSummary;
  findings: Finding[];
}
