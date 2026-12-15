import { execFileSync } from 'node:child_process';

export type FileChangeStatus = 'A' | 'M' | 'D' | 'R' | 'C' | 'T' | 'U' | '?';

export interface ChangedFile {
  path: string;
  status: FileChangeStatus;
  additions: number;
  deletions: number;
  oldPath?: string;
}

export interface GitCommit {
  hash: string;
  shortHash: string;
  subject: string;
  body: string;
  author: string;
  date: string;
}

export interface DiffStat {
  filesChanged: number;
  insertions: number;
  deletions: number;
  files: Array<{
    path: string;
    additions: number;
    deletions: number;
  }>;
}

export class GitError extends Error {
  constructor(
    message: string,
    public readonly exitCode?: number,
    public readonly stderr?: string,
  ) {
    super(message);
    this.name = 'GitError';
  }
}

const MAX_BUFFER = 50 * 1024 * 1024; // 50 MB for large diffs

export function runGit(
  args: string[],
  options?: { cwd?: string; input?: string; allowFailure?: boolean },
): string {
  try {
    return execFileSync('git', args, {
      cwd: options?.cwd ?? process.cwd(),
      encoding: 'utf8',
      maxBuffer: MAX_BUFFER,
      input: options?.input,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (err: unknown) {
    if (options?.allowFailure) {
      return '';
    }
    const e = err as { status?: number; stderr?: string | Buffer; message?: string };
    const stderrText =
      typeof e.stderr === 'string'
        ? e.stderr.trim()
        : Buffer.isBuffer(e.stderr)
          ? e.stderr.toString('utf8').trim()
          : '';
    throw new GitError(
      stderrText || e.message || `git ${args.join(' ')} failed`,
      e.status,
      stderrText,
    );
  }
}

export function isGitRepo(cwd?: string): boolean {
  const out = runGit(['rev-parse', '--is-inside-work-tree'], {
    cwd,
    allowFailure: true,
  }).trim();
  return out === 'true';
}

export function hasHeadCommit(cwd?: string): boolean {
  const out = runGit(['rev-parse', '--verify', 'HEAD'], {
    cwd,
    allowFailure: true,
  }).trim();
  return out.length > 0;
}

export function getStagedDiff(cwd?: string): string {
  return runGit(['diff', '--cached', '--no-color', '--no-ext-diff'], { cwd });
}

export function getUnstagedDiff(cwd?: string): string {
  return runGit(['diff', '--no-color', '--no-ext-diff'], { cwd });
}

export function getAllDiff(cwd?: string): string {
  if (hasHeadCommit(cwd)) {
    return runGit(['diff', 'HEAD', '--no-color', '--no-ext-diff'], { cwd });
  }
  const staged = getStagedDiff(cwd);
  const unstaged = getUnstagedDiff(cwd);
  return [staged, unstaged].filter(Boolean).join('\n');
}

function parseNumstat(output: string): Map<string, { additions: number; deletions: number }> {
  const map = new Map<string, { additions: number; deletions: number }>();
  for (const line of output.split('\n')) {
    if (!line.trim()) continue;
    const parts = line.split('\t');
    if (parts.length < 3) continue;
    const rawAdd = parts[0] ?? '0';
    const rawDel = parts[1] ?? '0';
    // Handle rename syntax in numstat: "a => b" or "dir/{a => b}"
    const filePath = parts.slice(2).join('\t').trim();
    const additions = rawAdd === '-' ? 0 : Number.parseInt(rawAdd, 10) || 0;
    const deletions = rawDel === '-' ? 0 : Number.parseInt(rawDel, 10) || 0;
    map.set(filePath, { additions, deletions });
  }
  return map;
}

function parseNameStatus(
  output: string,
  numstat: Map<string, { additions: number; deletions: number }>,
): ChangedFile[] {
  const files: ChangedFile[] = [];
  for (const line of output.split('\n')) {
    if (!line.trim()) continue;
    const parts = line.split('\t');
    const rawStatus = (parts[0] ?? 'M').trim();
    const status = (rawStatus[0] ?? 'M') as FileChangeStatus;

    if ((status === 'R' || status === 'C') && parts.length >= 3) {
      const oldPath = parts[1] ?? '';
      const newPath = parts[2] ?? '';
      const stats = numstat.get(newPath) ?? numstat.get(`${oldPath} => ${newPath}`) ?? {
        additions: 0,
        deletions: 0,
      };
      files.push({
        path: newPath,
        oldPath,
        status,
        additions: stats.additions,
        deletions: stats.deletions,
      });
    } else if (parts.length >= 2) {
      const filePath = parts[1] ?? '';
      const stats = numstat.get(filePath) ?? { additions: 0, deletions: 0 };
      files.push({
        path: filePath,
        status,
        additions: stats.additions,
        deletions: stats.deletions,
      });
    }
  }
  return files;
}

export function getChangedFiles(options?: {
  staged?: boolean;
  all?: boolean;
  cwd?: string;
}): ChangedFile[] {
  const cwd = options?.cwd;
  const useAll = Boolean(options?.all);
  const useStaged = options?.staged ?? !useAll;

  if (useAll) {
    const map = new Map<string, ChangedFile>();

    if (hasHeadCommit(cwd)) {
      const nameStatus = runGit(['diff', 'HEAD', '--name-status'], { cwd, allowFailure: true });
      const numstat = parseNumstat(runGit(['diff', 'HEAD', '--numstat'], { cwd, allowFailure: true }));
      for (const file of parseNameStatus(nameStatus, numstat)) {
        map.set(file.path, file);
      }
    } else {
      const stagedNS = runGit(['diff', '--cached', '--name-status'], { cwd, allowFailure: true });
      const stagedNum = parseNumstat(
        runGit(['diff', '--cached', '--numstat'], { cwd, allowFailure: true }),
      );
      for (const file of parseNameStatus(stagedNS, stagedNum)) {
        map.set(file.path, file);
      }
      const unstagedNS = runGit(['diff', '--name-status'], { cwd, allowFailure: true });
      const unstagedNum = parseNumstat(runGit(['diff', '--numstat'], { cwd, allowFailure: true }));
      for (const file of parseNameStatus(unstagedNS, unstagedNum)) {
        if (!map.has(file.path)) {
          map.set(file.path, file);
        }
      }
    }

    // Include untracked non-ignored files so sensitive files like `.env` are caught by `--all`
    const untracked = runGit(['ls-files', '--others', '--exclude-standard'], {
      cwd,
      allowFailure: true,
    });
    for (const filePath of untracked.split('\n')) {
      const trimmed = filePath.trim();
      if (trimmed && !map.has(trimmed)) {
        map.set(trimmed, {
          path: trimmed,
          status: '?',
          additions: 0,
          deletions: 0,
        });
      }
    }

    return Array.from(map.values());
  }

  const diffArgs = useStaged ? ['diff', '--cached'] : ['diff'];
  const nameStatus = runGit([...diffArgs, '--name-status'], { cwd, allowFailure: true });
  const numstat = parseNumstat(runGit([...diffArgs, '--numstat'], { cwd, allowFailure: true }));
  return parseNameStatus(nameStatus, numstat);
}

const RECORD_SEP = '\x1e';
const FIELD_SEP = '\x1f';

function parseGitLog(output: string): GitCommit[] {
  const commits: GitCommit[] = [];
  const records = output.split(RECORD_SEP);
  for (const record of records) {
    const trimmed = record.trim();
    if (!trimmed) continue;
    const fields = trimmed.split(FIELD_SEP);
    if (fields.length < 6) continue;
    commits.push({
      hash: (fields[0] ?? '').trim(),
      shortHash: (fields[1] ?? '').trim(),
      subject: (fields[2] ?? '').trim(),
      body: (fields[3] ?? '').trim(),
      author: (fields[4] ?? '').trim(),
      date: (fields[5] ?? '').trim(),
    });
  }
  return commits;
}

export function getCommitsSince(ref?: string | null, cwd?: string): GitCommit[] {
  if (!hasHeadCommit(cwd)) return [];
  const format = `%H${FIELD_SEP}%h${FIELD_SEP}%s${FIELD_SEP}%b${FIELD_SEP}%an${FIELD_SEP}%cs${RECORD_SEP}`;
  const range = ref ? `${ref}..HEAD` : 'HEAD';
  const output = runGit(['log', range, `--format=${format}`], { cwd });
  return parseGitLog(output);
}

export function getLatestTag(cwd?: string): string | null {
  const tag = runGit(['describe', '--tags', '--abbrev=0'], {
    cwd,
    allowFailure: true,
  }).trim();
  return tag || null;
}

export function getCurrentBranch(cwd?: string): string {
  const symbolic = runGit(['symbolic-ref', '--short', 'HEAD'], {
    cwd,
    allowFailure: true,
  }).trim();
  if (symbolic) return symbolic;
  const rev = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], {
    cwd,
    allowFailure: true,
  }).trim();
  return rev || 'HEAD';
}

export function refExists(ref: string, cwd?: string): boolean {
  const out = runGit(['rev-parse', '--verify', '--quiet', ref], {
    cwd,
    allowFailure: true,
  }).trim();
  return out.length > 0;
}

export function getDefaultBaseBranch(cwd?: string): string {
  for (const candidate of ['main', 'master', 'origin/main', 'origin/master']) {
    if (refExists(candidate, cwd)) {
      return candidate;
    }
  }
  return 'main';
}

export function getBranchCommits(baseBranch?: string, cwd?: string): GitCommit[] {
  if (!hasHeadCommit(cwd)) return [];
  const base = baseBranch ?? getDefaultBaseBranch(cwd);
  if (!refExists(base, cwd)) {
    throw new GitError(`Base branch or ref '${base}' not found.`);
  }
  const current = getCurrentBranch(cwd);
  if (current === base) {
    return [];
  }
  return getCommitsSince(base, cwd);
}

export function getBranchDiffStat(baseBranch?: string, cwd?: string): DiffStat {
  const base = baseBranch ?? getDefaultBaseBranch(cwd);
  if (!refExists(base, cwd)) {
    return { filesChanged: 0, insertions: 0, deletions: 0, files: [] };
  }
  const numstatRaw = runGit(['diff', '--numstat', `${base}...HEAD`], {
    cwd,
    allowFailure: true,
  });
  const files: DiffStat['files'] = [];
  let insertions = 0;
  let deletions = 0;

  for (const line of numstatRaw.split('\n')) {
    if (!line.trim()) continue;
    const parts = line.split('\t');
    if (parts.length < 3) continue;
    const add = parts[0] === '-' ? 0 : Number.parseInt(parts[0] ?? '0', 10) || 0;
    const del = parts[1] === '-' ? 0 : Number.parseInt(parts[1] ?? '0', 10) || 0;
    const filePath = parts.slice(2).join('\t').trim();
    insertions += add;
    deletions += del;
    files.push({ path: filePath, additions: add, deletions: del });
  }

  return {
    filesChanged: files.length,
    insertions,
    deletions,
    files,
  };
}

export function commitStaged(message: string, cwd?: string): string {
  runGit(['commit', '-F', '-'], { cwd, input: message });
  return runGit(['rev-parse', '--short', 'HEAD'], { cwd }).trim();
}
