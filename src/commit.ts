import { basename, dirname, extname } from 'node:path';
import type { ChangedFile } from './git.js';

export type ConventionalType =
  | 'feat'
  | 'fix'
  | 'docs'
  | 'refactor'
  | 'test'
  | 'chore'
  | 'ci'
  | 'build'
  | 'perf';

export interface CommitSuggestion {
  type: ConventionalType;
  scope: string | null;
  subject: string;
  body: string[];
  message: string;
  source: 'heuristic' | 'llm';
}

export interface CommitGenerateOptions {
  branch?: string;
  useLLM?: boolean;
  llm?: {
    url?: string;
    apiKey?: string;
    model?: string;
    fetchImpl?: typeof fetch;
  };
}

const CI_PATTERNS = [
  /^\.github\/workflows\//,
  /^\.circleci\//,
  /^\.gitlab-ci\.ya?ml$/,
  /^Jenkinsfile$/,
  /^\.travis\.yml$/,
  /^azure-pipelines\.ya?ml$/,
];

const DOC_PATTERNS = [
  /\.md$/i,
  /\.mdx$/i,
  /\.rst$/i,
  /^docs\//i,
  /^LICENSE/i,
  /^CHANGELOG/i,
  /^README/i,
];

const TEST_PATTERNS = [
  /(?:^|\/)(?:test|tests|__tests__|spec|specs)\//i,
  /\.(?:test|spec)\.[cm]?[jt]sx?$/i,
  /_test\.(?:go|py|rs)$/i,
];

const BUILD_PATTERNS = [
  /^package\.json$/,
  /^package-lock\.json$/,
  /^pnpm-lock\.yaml$/,
  /^yarn\.lock$/,
  /^tsconfig(?:\..+)?\.json$/,
  /^Dockerfile/i,
  /^docker-compose/i,
  /^Makefile$/,
  /^Cargo\.(?:toml|lock)$/,
  /^pyproject\.toml$/,
  /^go\.(?:mod|sum)$/,
  /\.(?:config)\.[cm]?[jt]s$/i,
];

const SOURCE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.rb',
  '.php',
  '.cs',
  '.cpp',
  '.c',
  '.swift',
]);

function matchesAny(filePath: string, patterns: RegExp[]): boolean {
  return patterns.some((re) => re.test(filePath));
}

function isSourceFile(filePath: string): boolean {
  if (matchesAny(filePath, TEST_PATTERNS) || matchesAny(filePath, BUILD_PATTERNS)) {
    return false;
  }
  return SOURCE_EXTENSIONS.has(extname(filePath).toLowerCase());
}

function extractAddedLines(diff: string): string[] {
  const added: string[] = [];
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith('+') && !line.startsWith('+++')) {
      added.push(line.slice(1));
    }
  }
  return added;
}

export function extractAddedSymbols(diff: string): string[] {
  const symbols = new Set<string>();
  const addedLines = extractAddedLines(diff);

  const patterns = [
    /^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)/,
    /^\s*export\s+(?:default\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)/,
    /^\s*export\s+(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/,
    /^\s*export\s+(?:interface|type|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/,
    /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/,
    /^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/,
    /^\s*pub\s+(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/,
  ];

  for (const line of addedLines) {
    for (const re of patterns) {
      const m = re.exec(line);
      if (m?.[1]) {
        symbols.add(m[1]);
        break;
      }
    }
  }

  return Array.from(symbols);
}

function typeFromBranch(branch?: string): ConventionalType | null {
  if (!branch) return null;
  const lower = branch.toLowerCase();
  if (/^(?:feat|feature)\//.test(lower)) return 'feat';
  if (/^(?:fix|bugfix|hotfix)\//.test(lower)) return 'fix';
  if (/^(?:docs|doc)\//.test(lower)) return 'docs';
  if (/^(?:refactor|cleanup)\//.test(lower)) return 'refactor';
  if (/^(?:test|tests)\//.test(lower)) return 'test';
  if (/^(?:ci|workflow)\//.test(lower)) return 'ci';
  if (/^(?:build|deps)\//.test(lower)) return 'build';
  if (/^(?:perf|opt)\//.test(lower)) return 'perf';
  if (/^chore\//.test(lower)) return 'chore';
  return null;
}

export function inferCommitType(
  files: ChangedFile[],
  diff: string,
  branch?: string,
): ConventionalType {
  if (files.length === 0) {
    return typeFromBranch(branch) ?? 'chore';
  }

  const paths = files.map((f) => f.path);

  // Pure category detection when all changed files belong to one area
  if (paths.every((p) => matchesAny(p, CI_PATTERNS))) return 'ci';
  if (paths.every((p) => matchesAny(p, DOC_PATTERNS))) return 'docs';
  if (paths.every((p) => matchesAny(p, TEST_PATTERNS))) return 'test';
  if (paths.every((p) => matchesAny(p, BUILD_PATTERNS))) return 'build';

  // Branch naming convention carries strong developer intent
  const branchType = typeFromBranch(branch);
  if (branchType) return branchType;

  const addedSourceFiles = files.filter((f) => f.status === 'A' && isSourceFile(f.path));
  const modifiedSourceFiles = files.filter((f) => f.status === 'M' && isSourceFile(f.path));
  const renamedFiles = files.filter((f) => f.status === 'R');
  const addedSymbols = extractAddedSymbols(diff);
  const addedLines = extractAddedLines(diff);
  const addedText = addedLines.join('\n').toLowerCase();

  // Check for strong bugfix signals on modified (not brand-new) files
  const fixSignals = [
    /\bfix(?:ed|es|ing)?\b/,
    /\bbug\b/,
    /\bhotfix\b/,
    /\bprevent\b/,
    /\bguard\b/,
    /\bedge\s*case\b/,
    /\bfallback\b/,
    /\bsanitize\b/,
    /\bnull\s*check\b/,
  ];
  const hasFixSignal = fixSignals.some((re) => re.test(addedText));

  if (addedSourceFiles.length > 0) {
    return 'feat';
  }

  if (modifiedSourceFiles.length > 0) {
    if (hasFixSignal && addedSymbols.length === 0) {
      return 'fix';
    }
    if (addedSymbols.length > 0) {
      return 'feat';
    }
    const totalAdd = files.reduce((sum, f) => sum + f.additions, 0);
    const totalDel = files.reduce((sum, f) => sum + f.deletions, 0);
    if (renamedFiles.length > 0 || (totalDel > 0 && Math.abs(totalAdd - totalDel) <= Math.max(5, totalAdd * 0.4))) {
      return 'refactor';
    }
    if (hasFixSignal) {
      return 'fix';
    }
    return 'refactor';
  }

  if (renamedFiles.length > 0) {
    return 'refactor';
  }

  return 'chore';
}

function normalizeScopeName(raw: string): string | null {
  const cleaned = raw
    .toLowerCase()
    .replace(/\.[^.]+$/, '')
    .replace(/\.(?:test|spec)$/, '')
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!cleaned || cleaned === 'index' || cleaned === 'main' || cleaned === 'src') {
    return null;
  }
  return cleaned;
}

function extractFileScopeCandidate(filePath: string): string | null {
  const parts = filePath.split('/').filter(Boolean);
  if (parts.length === 0) return null;

  const first = parts[0] ?? '';
  if (parts.length === 1) {
    if (first.toLowerCase() === 'readme.md') return 'readme';
    if (first === 'package.json' || first === 'package-lock.json') return 'deps';
    return normalizeScopeName(first);
  }

  if (first === '.github') return 'ci';
  if (first === 'docs') return parts[1] ? normalizeScopeName(parts[1]) : 'docs';

  if (['src', 'lib', 'app', 'apps', 'packages', 'pkg', 'internal', 'test', 'tests'].includes(first)) {
    const second = parts[1];
    if (!second) return null;
    return normalizeScopeName(second);
  }

  return normalizeScopeName(first);
}

export function inferCommitScope(files: ChangedFile[]): string | null {
  if (files.length === 0) return null;
  const candidates = new Set<string>();
  for (const file of files) {
    const scope = extractFileScopeCandidate(file.path);
    if (scope) candidates.add(scope);
  }

  if (candidates.size === 1) {
    return Array.from(candidates)[0] ?? null;
  }

  // If all files share a single non-root directory (e.g. src/auth/*)
  const dirs = new Set(
    files
      .map((f) => dirname(f.path))
      .filter((d) => d !== '.' && d !== 'src' && d !== 'lib'),
  );
  if (dirs.size === 1) {
    const onlyDir = Array.from(dirs)[0] ?? '';
    return normalizeScopeName(basename(onlyDir));
  }

  return null;
}

function buildDescription(
  type: ConventionalType,
  scope: string | null,
  files: ChangedFile[],
  addedSymbols: string[],
): string {
  const added = files.filter((f) => f.status === 'A');
  const deleted = files.filter((f) => f.status === 'D');
  const renamed = files.filter((f) => f.status === 'R');

  const humanizeName = (filePath: string): string => {
    const name = basename(filePath).replace(/\.[^.]+$/, '');
    return name.replace(/[-_]+/g, ' ');
  };

  if (files.length === 1) {
    const only = files[0]!;
    const label = humanizeName(only.path);
    if (only.status === 'A') {
      if (type === 'test') return `add ${label} tests`;
      if (type === 'docs') return `add ${label} documentation`;
      if (type === 'ci') return `add ${label} workflow`;
      return `add ${label} module`;
    }
    if (only.status === 'D') {
      return `remove ${label}`;
    }
    if (only.status === 'R' && only.oldPath) {
      return `rename ${humanizeName(only.oldPath)} to ${label}`;
    }
    if (type === 'fix') return `fix issue in ${label}`;
    if (type === 'docs') return `update ${label} documentation`;
    if (type === 'test') return `update ${label} tests`;
    if (type === 'build') return `update ${basename(only.path)} configuration`;
    if (type === 'ci') return `update ${label} workflow`;
    if (type === 'feat' && addedSymbols.length > 0) {
      const top = addedSymbols.slice(0, 2).join(' and ');
      return `add ${top}`;
    }
    if (type === 'refactor') return `simplify ${label} implementation`;
    return `update ${label}`;
  }

  const target = scope ?? `${files.length} files`;

  if (added.length === files.length) {
    if (type === 'test') return `add test suite for ${target}`;
    if (type === 'docs') return `add ${target} documentation`;
    return `add ${target} modules`;
  }

  if (deleted.length === files.length) {
    return `remove unused ${target} files`;
  }

  if (renamed.length === files.length) {
    return `reorganize ${target} file structure`;
  }

  switch (type) {
    case 'feat':
      if (addedSymbols.length > 0 && addedSymbols.length <= 2) {
        return `add ${addedSymbols.join(' and ')}`;
      }
      return `implement ${target} functionality`;
    case 'fix':
      return `resolve issues in ${target}`;
    case 'docs':
      return `update ${target} documentation`;
    case 'test':
      return `expand ${target} test coverage`;
    case 'ci':
      return `update CI workflows`;
    case 'build':
      return `update build and package configuration`;
    case 'perf':
      return `optimize ${target} performance`;
    case 'refactor':
      return `refactor ${target} implementation`;
    case 'chore':
    default:
      return `update ${target}`;
  }
}

function truncateSubject(header: string, maxLen = 72): string {
  if (header.length <= maxLen) return header;
  return `${header.slice(0, maxLen - 1).trimEnd()}…`;
}

function buildBodyBullets(files: ChangedFile[], addedSymbols: string[]): string[] {
  const bullets: string[] = [];

  if (addedSymbols.length > 0) {
    const list = addedSymbols.slice(0, 6).join(', ');
    const more = addedSymbols.length > 6 ? ` (+${addedSymbols.length - 6} more)` : '';
    bullets.push(`- Add exports: ${list}${more}`);
  }

  const statusVerb: Record<string, string> = {
    A: 'Add',
    M: 'Update',
    D: 'Remove',
    R: 'Rename',
    C: 'Copy',
  };

  const maxFiles = 8;
  for (const file of files.slice(0, maxFiles)) {
    const verb = statusVerb[file.status] ?? 'Update';
    const stat =
      file.additions > 0 || file.deletions > 0
        ? ` (+${file.additions}/-${file.deletions})`
        : '';
    if (file.status === 'R' && file.oldPath) {
      bullets.push(`- ${verb} ${file.oldPath} -> ${file.path}${stat}`);
    } else {
      bullets.push(`- ${verb} ${file.path}${stat}`);
    }
  }

  if (files.length > maxFiles) {
    bullets.push(`- ...and ${files.length - maxFiles} more files`);
  }

  return bullets;
}

/**
 * Generates a deterministic Conventional Commit message offline from git diff and changed files.
 */
export function generateHeuristicCommit(
  diff: string,
  files: ChangedFile[],
  branch?: string,
): CommitSuggestion {
  const type = inferCommitType(files, diff, branch);
  const scope = inferCommitScope(files);
  const addedSymbols = extractAddedSymbols(diff);
  const description = buildDescription(type, scope, files, addedSymbols).replace(/\.+$/, '');

  const prefix = scope ? `${type}(${scope}): ` : `${type}: `;
  const subject = truncateSubject(`${prefix}${description}`);
  const body = buildBodyBullets(files, addedSymbols);
  const message = body.length > 0 ? `${subject}\n\n${body.join('\n')}` : subject;

  return {
    type,
    scope,
    subject,
    body,
    message,
    source: 'heuristic',
  };
}

function resolveLLMEndpoint(rawUrl?: string): string {
  const base = (rawUrl || process.env.SHIP_LLM_URL || 'http://localhost:11434/v1/chat/completions').trim();
  if (base.endsWith('/chat/completions')) return base;
  if (base.endsWith('/v1') || base.endsWith('/v1/')) {
    return `${base.replace(/\/+$/, '')}/chat/completions`;
  }
  return base;
}

function resolveLLMModel(endpoint: string, explicitModel?: string): string {
  if (explicitModel) return explicitModel;
  if (process.env.SHIP_LLM_MODEL) return process.env.SHIP_LLM_MODEL;
  if (endpoint.includes('localhost') || endpoint.includes('127.0.0.1')) {
    return 'llama3.2';
  }
  return 'gpt-4o-mini';
}

function cleanLLMOutput(raw: string): string {
  let text = raw.trim();
  // Strip wrapping markdown code blocks if the model returned one
  const fence = /^```(?:[a-z]+)?\n([\s\S]*?)\n```$/i.exec(text);
  if (fence?.[1]) {
    text = fence[1].trim();
  }
  return text;
}

/**
 * Enhances a commit suggestion via any OpenAI-compatible or local Ollama chat completions endpoint.
 */
export async function enhanceCommitWithLLM(
  diff: string,
  files: ChangedFile[],
  heuristic: CommitSuggestion,
  options?: CommitGenerateOptions['llm'],
): Promise<CommitSuggestion> {
  const endpoint = resolveLLMEndpoint(options?.url);
  const apiKey = options?.apiKey ?? process.env.SHIP_LLM_API_KEY;
  const model = resolveLLMModel(endpoint, options?.model);
  const fetchFn = options?.fetchImpl ?? fetch;

  const truncatedDiff =
    diff.length > 12000 ? `${diff.slice(0, 12000)}\n\n... [diff truncated]` : diff;
  const fileSummary = files
    .map((f) => `${f.status} ${f.path} (+${f.additions}/-${f.deletions})`)
    .join('\n');

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const response = await fetchFn(endpoint, {
    method: 'POST',
    headers,
    signal: AbortSignal.timeout(20000),
    body: JSON.stringify({
      model,
      temperature: 0.2,
      messages: [
        {
          role: 'system',
          content:
            'You are a senior engineer writing concise Conventional Commit messages. Output ONLY the commit message (subject line <= 72 chars in format `type(scope): imperative summary`, blank line, and 2-5 concise bullet points). No markdown fences or extra commentary.',
        },
        {
          role: 'user',
          content: `Changed files:\n${fileSummary}\n\nBaseline suggestion:\n${heuristic.message}\n\nGit diff:\n${truncatedDiff}`,
        },
      ],
    }),
  });

  if (!response.ok) {
    const errBody = await response.text().catch(() => '');
    throw new Error(
      `LLM request failed (${response.status} ${response.statusText})${errBody ? `: ${errBody.slice(0, 200)}` : ''}`,
    );
  }

  const data = (await response.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const content = data.choices?.[0]?.message?.content;
  if (!content || !content.trim()) {
    throw new Error('LLM returned an empty commit message.');
  }

  const cleaned = cleanLLMOutput(content);
  const lines = cleaned.split(/\r?\n/);
  const subject = (lines[0] ?? heuristic.subject).trim();
  const body = lines
    .slice(1)
    .map((l) => l.trimEnd())
    .filter((l) => l.trim().length > 0);

  const parsedHeader = /^([a-z]+)(?:\(([^)]+)\))?!?:\s+/.exec(subject);
  const type = (parsedHeader?.[1] as ConventionalType | undefined) ?? heuristic.type;
  const scope = parsedHeader?.[2] ?? heuristic.scope;

  return {
    type,
    scope,
    subject,
    body,
    message: body.length > 0 ? `${subject}\n\n${body.join('\n')}` : subject,
    source: 'llm',
  };
}

export async function generateCommitMessage(
  diff: string,
  files: ChangedFile[],
  options?: CommitGenerateOptions,
): Promise<CommitSuggestion> {
  const heuristic = generateHeuristicCommit(diff, files, options?.branch);
  if (!options?.useLLM) {
    return heuristic;
  }
  return enhanceCommitWithLLM(diff, files, heuristic, options.llm);
}
