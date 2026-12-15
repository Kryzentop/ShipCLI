#!/usr/bin/env node
import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { c } from './colors.js';
import {
  GitError,
  commitStaged,
  getAllDiff,
  getBranchCommits,
  getBranchDiffStat,
  getChangedFiles,
  getCommitsSince,
  getCurrentBranch,
  getDefaultBaseBranch,
  getLatestTag,
  getStagedDiff,
  isGitRepo,
} from './git.js';
import { scanDiff, type Finding } from './scanner.js';
import { generateCommitMessage } from './commit.js';
import { generateChangelog, writeChangelogFile } from './changelog.js';
import { generatePRDescription } from './pr.js';

function getVersion(): string {
  try {
    const pkgRaw = readFileSync(new URL('../package.json', import.meta.url), 'utf8');
    const pkg = JSON.parse(pkgRaw) as { version?: string };
    return pkg.version ?? '1.0.0';
  } catch {
    return '1.0.0';
  }
}

function printHelp(): void {
  const version = getVersion();
  console.log(`
${c.bold(c.cyan(`ShipCLI`))} ${c.dim(`v${version}`)}
Zero-dependency Git security auditor, Conventional Commit generator, changelog builder & PR drafter.

${c.bold('USAGE')}
  ship <command> [options]

${c.bold('COMMANDS')}
  ${c.cyan('check')}      Audit git diff for leaked secrets, debug artifacts, conflicts & sensitive files
             ${c.dim('Options: --all (scan staged + unstaged + untracked), --json')}

  ${c.cyan('commit')}     Generate a Conventional Commit message from staged changes
             ${c.dim('Options: --apply (commit immediately), --llm (enhance via OpenAI/Ollama)')}

  ${c.cyan('changelog')}  Build a Keep-a-Changelog Markdown section from git history
             ${c.dim('Options: --from <ref>, --version <ver>, --write (prepend to CHANGELOG.md)')}

  ${c.cyan('pr')}         Draft a structured Pull Request title & Markdown description
             ${c.dim('Options: --base <branch> (default: auto-detect main/master)')}

${c.bold('GLOBAL OPTIONS')}
  -h, --help      Show this help message
  -v, --version   Show version number

${c.bold('OPTIONAL LLM ENVIRONMENT VARIABLES')}
  SHIP_LLM_URL      OpenAI-compatible or Ollama endpoint (default: http://localhost:11434/v1/chat/completions)
  SHIP_LLM_API_KEY  Bearer API key (optional for local Ollama)
  SHIP_LLM_MODEL    Model name (default: llama3.2 for local, gpt-4o-mini for remote)

${c.bold('EXAMPLES')}
  ship check
  ship check --all --json
  ship commit --apply
  ship commit --llm
  ship changelog --from v1.0.0 --write
  ship pr --base main
`);
}

interface ParsedArgs {
  command: string | null;
  flags: Map<string, string | boolean>;
  positionals: string[];
}

function parseArgs(argv: string[]): ParsedArgs {
  const flags = new Map<string, string | boolean>();
  const positionals: string[] = [];
  const valueFlags = new Set(['from', 'base', 'version']);

  let command: string | null = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') {
      flags.set('help', true);
      continue;
    }
    if (arg === '--version' || arg === '-v') {
      flags.set('version', true);
      continue;
    }
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        flags.set(key, val);
      } else {
        const key = arg.slice(2);
        if (valueFlags.has(key) && i + 1 < argv.length && !argv[i + 1]!.startsWith('-')) {
          flags.set(key, argv[++i]!);
        } else {
          flags.set(key, true);
        }
      }
      continue;
    }
    if (!command) {
      command = arg;
    } else {
      positionals.push(arg);
    }
  }

  return { command, flags, positionals };
}

function requireGitRepo(cwd: string): boolean {
  if (!isGitRepo(cwd)) {
    console.error(`${c.red('✖')} Not inside a Git repository.`);
    return false;
  }
  return true;
}

function formatFinding(f: Finding): string {
  const badge =
    f.severity === 'error'
      ? c.bold(c.red('ERROR'))
      : c.bold(c.yellow('WARN '));
  const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
  const preview = f.matchPreview ? c.dim(` (${f.matchPreview})`) : '';
  return `  ${badge}  ${c.cyan(loc)}  ${f.message}${preview}  ${c.gray(`[${f.ruleId}]`)}`;
}

function handleCheck(flags: Map<string, string | boolean>, cwd: string): number {
  if (!requireGitRepo(cwd)) return 1;

  const scanAll = flags.get('all') === true;
  const asJson = flags.get('json') === true;

  const diff = scanAll ? getAllDiff(cwd) : getStagedDiff(cwd);
  const changedFiles = getChangedFiles({ all: scanAll, staged: !scanAll, cwd });
  const filePaths = changedFiles.map((f) => f.path);

  const result = scanDiff(diff, { filePaths, cwd });

  if (asJson) {
    console.log(
      JSON.stringify(
        {
          ok: !result.hasErrors,
          scope: scanAll ? 'all' : 'staged',
          filesScanned: result.filesScanned,
          linesScanned: result.linesScanned,
          errorCount: result.errorCount,
          warningCount: result.warningCount,
          findings: result.findings,
        },
        null,
        2,
      ),
    );
    return result.hasErrors ? 1 : 0;
  }

  const scopeLabel = scanAll ? 'working tree' : 'staged changes';

  if (result.filesScanned === 0 && result.findings.length === 0) {
    console.log(
      `${c.green('✔')} No ${scopeLabel} to scan.${!scanAll ? c.dim(' (Use --all to include unstaged and untracked files)') : ''}`,
    );
    return 0;
  }

  if (result.findings.length === 0) {
    console.log(
      `${c.green('✔')} ${c.bold('ShipCLI check passed')} — scanned ${result.filesScanned} file(s), ${result.linesScanned} added line(s) in ${scopeLabel}.`,
    );
    return 0;
  }

  console.log(
    `\n${c.bold('ShipCLI Security & Quality Audit')} ${c.dim(`(${scopeLabel})`)}\n`,
  );
  for (const finding of result.findings) {
    console.log(formatFinding(finding));
  }

  console.log('');
  const summaryParts = [
    result.errorCount > 0 ? c.red(`${result.errorCount} error(s)`) : c.green('0 errors'),
    result.warningCount > 0 ? c.yellow(`${result.warningCount} warning(s)`) : c.dim('0 warnings'),
    c.dim(`${result.filesScanned} file(s), ${result.linesScanned} line(s) scanned`),
  ];
  console.log(`Summary: ${summaryParts.join(' · ')}`);

  if (result.hasErrors) {
    console.error(
      `${c.red('✖')} Blocking issues detected. Resolve errors before committing or shipping.`,
    );
    return 1;
  }

  console.log(`${c.yellow('⚠')} Passed with warnings.`);
  return 0;
}

async function handleCommit(flags: Map<string, string | boolean>, cwd: string): Promise<number> {
  if (!requireGitRepo(cwd)) return 1;

  const apply = flags.get('apply') === true;
  const useLLM = flags.get('llm') === true;

  const files = getChangedFiles({ staged: true, cwd });
  const diff = getStagedDiff(cwd);

  if (files.length === 0 && !diff.trim()) {
    console.error(
      `${c.red('✖')} No staged changes found. Stage files with ${c.cyan('git add <files>')} first.`,
    );
    return 1;
  }

  const branch = getCurrentBranch(cwd);

  let suggestion;
  try {
    suggestion = await generateCommitMessage(diff, files, { branch, useLLM });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`${c.red('✖')} Failed to generate commit message: ${message}`);
    return 1;
  }

  const badge = suggestion.source === 'llm' ? c.magenta('[LLM]') : c.cyan('[Offline]');
  console.log(`\n${c.bold('Suggested Conventional Commit')} ${badge}\n`);
  console.log(suggestion.message);
  console.log('');

  if (apply) {
    const hash = commitStaged(suggestion.message, cwd);
    console.log(`${c.green('✔')} Committed staged changes as ${c.bold(c.cyan(hash))}.`);
  } else {
    console.log(c.dim('Tip: pass --apply to commit automatically, or --llm to refine with an LLM.'));
  }

  return 0;
}

function handleChangelog(flags: Map<string, string | boolean>, cwd: string): number {
  if (!requireGitRepo(cwd)) return 1;

  const fromFlag = typeof flags.get('from') === 'string' ? (flags.get('from') as string) : undefined;
  const versionFlag =
    typeof flags.get('version') === 'string' ? (flags.get('version') as string) : undefined;
  const write = flags.get('write') === true;

  const fromRef = fromFlag ?? getLatestTag(cwd);
  const commits = getCommitsSince(fromRef, cwd);
  const markdown = generateChangelog(commits, {
    version: versionFlag,
    fromRef,
  });

  if (write) {
    const filePath = writeChangelogFile(markdown, { cwd });
    console.log(
      `${c.green('✔')} Updated ${c.cyan(filePath)} with ${commits.length} commit(s)${fromRef ? ` since ${fromRef}` : ''}.`,
    );
  } else {
    process.stdout.write(markdown);
  }

  return 0;
}

function handlePR(flags: Map<string, string | boolean>, cwd: string): number {
  if (!requireGitRepo(cwd)) return 1;

  const baseFlag = typeof flags.get('base') === 'string' ? (flags.get('base') as string) : undefined;
  const baseBranch = baseFlag ?? getDefaultBaseBranch(cwd);
  const branch = getCurrentBranch(cwd);

  const commits = getBranchCommits(baseBranch, cwd);
  const diffStat = getBranchDiffStat(baseBranch, cwd);

  if (commits.length === 0) {
    console.error(
      `${c.yellow('⚠')} No commits found on branch '${branch}' ahead of '${baseBranch}'.`,
    );
    return 1;
  }

  const draft = generatePRDescription(commits, diffStat, { branch, baseBranch });
  process.stdout.write(draft.markdown);
  return 0;
}

export async function runCli(argv: string[], cwd: string = process.cwd()): Promise<number> {
  const { command, flags } = parseArgs(argv);

  if (flags.get('version') === true && !command) {
    console.log(getVersion());
    return 0;
  }

  if (!command || command === 'help' || flags.get('help') === true) {
    printHelp();
    return 0;
  }

  try {
    switch (command) {
      case 'check':
        return handleCheck(flags, cwd);
      case 'commit':
        return await handleCommit(flags, cwd);
      case 'changelog':
        return handleChangelog(flags, cwd);
      case 'pr':
        return handlePR(flags, cwd);
      default:
        console.error(
          `${c.red('✖')} Unknown command '${command}'. Run ${c.cyan('ship --help')} for usage.`,
        );
        return 1;
    }
  } catch (err: unknown) {
    if (err instanceof GitError) {
      console.error(`${c.red('✖')} Git error: ${err.message}`);
      return 1;
    }
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`${c.red('✖')} ${msg}`);
    return 1;
  }
}

function isEntryPoint(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return process.argv[1].endsWith('/cli.js') || process.argv[1].endsWith('\\cli.js');
  }
}

if (isEntryPoint()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
