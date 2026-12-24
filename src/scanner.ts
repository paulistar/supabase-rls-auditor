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

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

function isWithinRoot(realRoot: string, realTarget: string): boolean {
  const rel = path.relative(realRoot, realTarget);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function maybeAddFile(
  realRoot: string,
  baseRoot: string,
  fullPath: string,
  seenFiles: Set<string>,
  results: ProjectFile[]
): void {
  let realFile: string;
  try {
    realFile = fs.realpathSync(fullPath);
  } catch {
    return;
  }

  if (!isWithinRoot(realRoot, realFile) || seenFiles.has(realFile)) {
    return;
  }

  const stat = fs.statSync(realFile);
  if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
    return;
  }

  const fileName = path.basename(fullPath);
  const ext = path.extname(fileName).toLowerCase();
  const isEnv = fileName.startsWith('.env');
  if (!SCANNABLE_EXTENSIONS.has(ext) && !isEnv) {
    return;
  }

  seenFiles.add(realFile);
  const rel = path.relative(baseRoot, fullPath).replace(/\\/g, '/');
  results.push({
    path: fullPath,
    relativePath: rel || fileName,
    content: fs.readFileSync(realFile, 'utf8'),
    ext: isEnv ? '.env' : ext
  });
}

function collectFiles(
  realRoot: string,
  rootDir: string,
  currentDir: string,
  visitedDirs: Set<string>,
  seenFiles: Set<string>,
  results: ProjectFile[]
): void {
  let realCurrent: string;
  try {
    realCurrent = fs.realpathSync(currentDir);
  } catch {
    return;
  }

  if (!isWithinRoot(realRoot, realCurrent) || visitedDirs.has(realCurrent)) {
    return;
  }
  visitedDirs.add(realCurrent);

  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORED_DIRS.has(entry.name)) {
        collectFiles(realRoot, rootDir, fullPath, visitedDirs, seenFiles, results);
      }
      continue;
    }
    if (entry.isFile() || entry.isSymbolicLink()) {
      let targetStat: fs.Stats;
      try {
        targetStat = fs.statSync(fullPath);
      } catch {
        continue;
      }
      if (targetStat.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          collectFiles(realRoot, rootDir, fullPath, visitedDirs, seenFiles, results);
        }
      } else if (targetStat.isFile()) {
        maybeAddFile(realRoot, rootDir, fullPath, seenFiles, results);
      }
    }
  }
}

export function scanDirectory(
  targetDirs: string | string[],
  rules: RuleDefinition[] = ALL_RULES
): AuditReport {
  const targets = Array.isArray(targetDirs) ? targetDirs : [targetDirs];
  if (targets.length === 0) {
    throw new Error('At least one target directory or file must be specified.');
  }

  const files: ProjectFile[] = [];
  const visitedDirs = new Set<string>();
  const seenFiles = new Set<string>();
  const cwd = process.cwd();

  for (const targetDir of targets) {
    const resolvedTarget = path.resolve(targetDir);
    if (!fs.existsSync(resolvedTarget)) {
      throw new Error(`Target directory does not exist: ${resolvedTarget}`);
    }

    const stat = fs.statSync(resolvedTarget);
    if (stat.isFile()) {
      const realFile = fs.realpathSync(resolvedTarget);
      maybeAddFile(realFile, cwd, resolvedTarget, seenFiles, files);
    } else {
      const realRoot = fs.realpathSync(resolvedTarget);
      collectFiles(realRoot, resolvedTarget, resolvedTarget, visitedDirs, seenFiles, files);
    }
  }

  const primaryRoot = path.resolve(targets[0]);
  const findings: Finding[] = [];
  for (const rule of rules) {
    findings.push(...rule.check({ rootDir: primaryRoot, files }));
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
