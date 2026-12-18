import fs from 'node:fs';
import path from 'node:path';
import { ALL_RULES } from './rules/index.js';
import { AuditReport, Finding, ProjectFile, RuleDefinition, Severity } from './types.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  '.next',
  'build',
  'coverage',
  '.turbo',
  '.vercel'
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.sql',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.env',
  '.toml'
]);

function collectFiles(rootDir: string, currentDir: string, results: ProjectFile[]): void {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!IGNORED_DIRS.has(entry.name)) {
        collectFiles(rootDir, path.join(currentDir, entry.name), results);
      }
      continue;
    }
    if (!entry.isFile()) continue;

    const fullPath = path.join(currentDir, entry.name);
    const ext = path.extname(entry.name).toLowerCase();
    const isEnv = entry.name.startsWith('.env');
    if (!SCANNABLE_EXTENSIONS.has(ext) && !isEnv) {
      continue;
    }

    const content = fs.readFileSync(fullPath, 'utf8');
    results.push({
      path: fullPath,
      relativePath: path.relative(rootDir, fullPath).replace(/\\/g, '/'),
      content,
      ext: isEnv && !ext ? '.env' : ext
    });
  }
}

export function scanDirectory(targetDir: string, rules: RuleDefinition[] = ALL_RULES): AuditReport {
  const resolvedDir = path.resolve(targetDir);
  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Target directory does not exist: ${resolvedDir}`);
  }

  const files: ProjectFile[] = [];
  const stat = fs.statSync(resolvedDir);
  if (stat.isFile()) {
    const ext = path.extname(resolvedDir).toLowerCase();
    files.push({
      path: resolvedDir,
      relativePath: path.basename(resolvedDir),
      content: fs.readFileSync(resolvedDir, 'utf8'),
      ext
    });
  } else {
    collectFiles(resolvedDir, resolvedDir, files);
  }

  const findings: Finding[] = [];
  for (const rule of rules) {
    findings.push(...rule.check({ rootDir: resolvedDir, files }));
  }

  findings.sort((a, b) => {
    const weight: Record<Severity, number> = { high: 3, medium: 2, low: 1 };
    if (weight[b.severity] !== weight[a.severity]) {
      return weight[b.severity] - weight[a.severity];
    }
    return a.file.localeCompare(b.file) || a.line - b.line;
  });

  const summary = {
    total: findings.length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    filesScanned: files.length
  };

  return { summary, findings };
}

export function shouldFail(findings: Finding[], failOn: Severity): boolean {
  const threshold: Record<Severity, number> = { low: 1, medium: 2, high: 3 };
  const minWeight = threshold[failOn];
  return findings.some((f) => threshold[f.severity] >= minWeight);
}
