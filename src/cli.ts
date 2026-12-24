#!/usr/bin/env node
import { formatJson } from './formatters/json.js';
import { formatSarif } from './formatters/sarif.js';
import { formatTable } from './formatters/table.js';
import { scanDirectory, shouldFail } from './scanner.js';
import { OutputFormat, Severity } from './types.js';

interface CliOptions {
  targetDirs: string[];
  format: OutputFormat;
  failOn: Severity;
  help: boolean;
}

function parseArgs(argv: string[]): CliOptions {
  const targetDirs: string[] = [];
  let format: OutputFormat = 'table';
  let failOn: Severity = 'high';
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--format') {
      const val = argv[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error('Missing value for --format. Expected table, json, or sarif.');
      }
      i++;
      if (val === 'table' || val === 'json' || val === 'sarif') {
        format = val;
      } else {
        throw new Error(`Invalid --format "${val}". Expected table, json, or sarif.`);
      }
    } else if (arg === '--fail-on') {
      const val = argv[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error('Missing value for --fail-on. Expected high, medium, or low.');
      }
      i++;
      if (val === 'high' || val === 'medium' || val === 'low') {
        failOn = val;
      } else {
        throw new Error(`Invalid --fail-on "${val}". Expected high, medium, or low.`);
      }
    } else if (!arg.startsWith('-')) {
      targetDirs.push(arg);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return {
    targetDirs: targetDirs.length > 0 ? targetDirs : ['.'],
    format,
    failOn,
    help
  };
}

function printHelp(): void {
  console.log([
    'supabase-rls-auditor - Static AppSec auditor for Supabase projects',
    '',
    'Usage:',
    '  supabase-rls-auditor [dir...] [--format table|json|sarif] [--fail-on high|medium|low]',
    '',
    'Options:',
    '  --format   Output format: table (default), json, or sarif',
    '  --fail-on  Minimum severity that triggers exit code 1: high (default), medium, or low',
    '  -h, --help Show this help message'
  ].join('\n'));
}

function main(): void {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
      printHelp();
      process.exit(0);
    }

    const report = scanDirectory(opts.targetDirs);

    if (opts.format === 'json') {
      console.log(formatJson(report));
    } else if (opts.format === 'sarif') {
      console.log(formatSarif(report));
    } else {
      console.log(formatTable(report));
    }

    process.exit(shouldFail(report.findings, opts.failOn) ? 1 : 0);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Error: ${message}`);
    process.exit(2);
  }
}

main();
