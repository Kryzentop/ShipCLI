import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { GitCommit } from './git.js';

export interface ParsedCommit {
  commit: GitCommit;
  type: string;
  scope: string | null;
  description: string;
  breaking: boolean;
  conventional: boolean;
}

export interface ChangelogOptions {
  version?: string;
  date?: string;
  fromRef?: string | null;
}

const SECTION_ORDER: Array<{ key: string; title: string }> = [
  { key: 'breaking', title: 'Breaking Changes' },
  { key: 'feat', title: 'Added' },
  { key: 'fix', title: 'Fixed' },
  { key: 'security', title: 'Security' },
  { key: 'perf', title: 'Performance' },
  { key: 'refactor', title: 'Changed' },
  { key: 'docs', title: 'Documentation' },
  { key: 'test', title: 'Tests' },
  { key: 'maintenance', title: 'Maintenance' },
  { key: 'other', title: 'Other Changes' },
];

const MAINTENANCE_TYPES = new Set(['chore', 'build', 'ci', 'style', 'deps']);

const CONVENTIONAL_RE = /^([a-zA-Z]+)(?:\(([^)]+)\))?(!)?:\s+(.+)$/;

export function parseConventionalCommit(commit: GitCommit): ParsedCommit {
  const match = CONVENTIONAL_RE.exec(commit.subject.trim());
  const hasBreakingFooter = /^BREAKING[ -]CHANGE:/m.test(commit.body);

  if (!match) {
    return {
      commit,
      type: 'other',
      scope: null,
      description: commit.subject.trim(),
      breaking: hasBreakingFooter,
      conventional: false,
    };
  }

  const rawType = (match[1] ?? 'other').toLowerCase();
  const scope = match[2]?.trim() || null;
  const bang = Boolean(match[3]);
  const description = (match[4] ?? commit.subject).trim();

  return {
    commit,
    type: rawType,
    scope,
    description,
    breaking: bang || hasBreakingFooter,
    conventional: true,
  };
}

function sectionKeyFor(parsed: ParsedCommit): string {
  if (parsed.breaking) return 'breaking';
  if (parsed.type === 'feat') return 'feat';
  if (parsed.type === 'fix') return 'fix';
  if (parsed.type === 'security') return 'security';
  if (parsed.type === 'perf') return 'perf';
  if (parsed.type === 'refactor') return 'refactor';
  if (parsed.type === 'docs') return 'docs';
  if (parsed.type === 'test') return 'test';
  if (MAINTENANCE_TYPES.has(parsed.type)) return 'maintenance';
  return 'other';
}

function formatEntry(parsed: ParsedCommit): string {
  const scopePrefix = parsed.scope ? `**${parsed.scope}**: ` : '';
  const hashSuffix = parsed.commit.shortHash ? ` (\`${parsed.commit.shortHash}\`)` : '';
  return `- ${scopePrefix}${parsed.description}${hashSuffix}`;
}

export function generateChangelog(
  commits: GitCommit[],
  options?: ChangelogOptions,
): string {
  const version = options?.version?.trim() || 'Unreleased';
  const date = options?.date ?? new Date().toISOString().slice(0, 10);

  if (commits.length === 0) {
    return `## [${version}] - ${date}\n\n_No commits found in this range._\n`;
  }

  const buckets = new Map<string, ParsedCommit[]>();
  for (const section of SECTION_ORDER) {
    buckets.set(section.key, []);
  }

  for (const commit of commits) {
    // Skip pure merge commits unless they carry meaningful breaking changes
    if (/^Merge (?:branch|pull request|remote-tracking branch)\b/i.test(commit.subject)) {
      continue;
    }
    const parsed = parseConventionalCommit(commit);
    const key = sectionKeyFor(parsed);
    buckets.get(key)?.push(parsed);
  }

  const lines: string[] = [`## [${version}] - ${date}`];
  if (options?.fromRef) {
    lines.push('', `_Changes since \`${options.fromRef}\`_`);
  }

  let totalEntries = 0;
  for (const section of SECTION_ORDER) {
    const items = buckets.get(section.key) ?? [];
    if (items.length === 0) continue;
    totalEntries += items.length;
    lines.push('', `### ${section.title}`, '');
    for (const item of items) {
      lines.push(formatEntry(item));
    }
  }

  if (totalEntries === 0) {
    lines.push('', '_No notable user-facing changes in this range._');
  }

  return `${lines.join('\n')}\n`;
}

const CHANGELOG_HEADER = `# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
`;

export function writeChangelogFile(
  sectionMarkdown: string,
  options?: { cwd?: string; filePath?: string },
): string {
  const target = resolve(options?.cwd ?? process.cwd(), options?.filePath ?? 'CHANGELOG.md');
  const trimmedSection = sectionMarkdown.trim();

  if (!existsSync(target)) {
    const content = `${CHANGELOG_HEADER}\n${trimmedSection}\n`;
    writeFileSync(target, content, 'utf8');
    return target;
  }

  const existing = readFileSync(target, 'utf8');
  const firstHeadingMatch = /^##\s+/m.exec(existing);

  let updated: string;
  if (firstHeadingMatch && firstHeadingMatch.index !== undefined) {
    const before = existing.slice(0, firstHeadingMatch.index).trimEnd();
    const after = existing.slice(firstHeadingMatch.index).trimStart();
    updated = `${before}\n\n${trimmedSection}\n\n${after}`;
  } else {
    updated = `${existing.trimEnd()}\n\n${trimmedSection}\n`;
  }

  writeFileSync(target, updated, 'utf8');
  return target;
}
