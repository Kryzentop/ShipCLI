import { parseConventionalCommit, type ParsedCommit } from './changelog.js';
import type { DiffStat, GitCommit } from './git.js';

export interface PRDraft {
  title: string;
  body: string;
  markdown: string;
}

export interface PRGenerateOptions {
  branch?: string;
  baseBranch?: string;
}

function capitalize(text: string): string {
  if (!text) return text;
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function humanizeBranch(branch: string): string {
  // Strip prefixes like feat/, fix/, chore/, users/name/
  const cleaned = branch
    .replace(/^(?:feat|feature|fix|bugfix|hotfix|refactor|docs|chore|ci|test)\//i, '')
    .replace(/[-_/]+/g, ' ')
    .trim();
  return capitalize(cleaned || branch);
}

function inferPRTitle(parsedCommits: ParsedCommit[], branch?: string): string {
  if (parsedCommits.length === 1) {
    const only = parsedCommits[0]!;
    return only.commit.subject;
  }

  if (branch && branch !== 'HEAD' && branch !== 'main' && branch !== 'master') {
    const prefixMatch = /^(feat|feature|fix|bugfix|hotfix|refactor|docs|chore|ci|test)\//i.exec(
      branch,
    );
    const label = humanizeBranch(branch);
    if (prefixMatch?.[1]) {
      const normalizedType = prefixMatch[1]
        .toLowerCase()
        .replace('feature', 'feat')
        .replace('bugfix', 'fix')
        .replace('hotfix', 'fix');
      return `${normalizedType}: ${label.charAt(0).toLowerCase()}${label.slice(1)}`;
    }
    return label;
  }

  // Fallback to dominant commit type
  const typeCounts = new Map<string, number>();
  for (const p of parsedCommits) {
    if (p.conventional) {
      typeCounts.set(p.type, (typeCounts.get(p.type) ?? 0) + 1);
    }
  }
  const topType =
    Array.from(typeCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'chore';

  const latest = parsedCommits[0];
  if (latest) {
    return `${topType}: ${latest.description}`;
  }
  return 'chore: update branch changes';
}

function groupChangesByArea(parsedCommits: ParsedCommit[]): Map<string, ParsedCommit[]> {
  const groups = new Map<string, ParsedCommit[]>();

  const areaLabels: Record<string, string> = {
    feat: 'Features',
    fix: 'Bug Fixes',
    refactor: 'Refactoring',
    perf: 'Performance',
    docs: 'Documentation',
    test: 'Tests',
    ci: 'CI / Automation',
    build: 'Build & Dependencies',
    chore: 'Maintenance',
    security: 'Security',
    other: 'Other',
  };

  for (const parsed of parsedCommits) {
    const area = parsed.scope
      ? `Scope: \`${parsed.scope}\``
      : (areaLabels[parsed.type] ?? 'Other');
    const list = groups.get(area) ?? [];
    list.push(parsed);
    groups.set(area, list);
  }

  return groups;
}

export function generatePRDescription(
  commits: GitCommit[],
  diffStat: DiffStat,
  options?: PRGenerateOptions,
): PRDraft {
  const nonMergeCommits = commits.filter(
    (c) => !/^Merge (?:branch|pull request|remote-tracking branch)\b/i.test(c.subject),
  );
  const parsedCommits = nonMergeCommits.map(parseConventionalCommit);
  const title = inferPRTitle(parsedCommits, options?.branch);

  const lines: string[] = [];

  // Summary
  lines.push('## Summary', '');
  const branchInfo =
    options?.branch && options?.baseBranch
      ? `Merges \`${options.branch}\` into \`${options.baseBranch}\` with `
      : 'Includes ';
  const commitWord = parsedCommits.length === 1 ? 'commit' : 'commits';
  const fileWord = diffStat.filesChanged === 1 ? 'file' : 'files';
  lines.push(
    `${branchInfo}**${parsedCommits.length} ${commitWord}** across **${diffStat.filesChanged} ${fileWord}** (\`+${diffStat.insertions}\` / \`-${diffStat.deletions}\`).`,
  );

  const breaking = parsedCommits.filter((p) => p.breaking);
  if (breaking.length > 0) {
    lines.push('', '> **Breaking Changes**:');
    for (const b of breaking) {
      lines.push(`> - ${b.description} (\`${b.commit.shortHash}\`)`);
    }
  }

  // Changes by Area
  lines.push('', '## Changes by Area');
  if (parsedCommits.length === 0) {
    lines.push('', '_No commits ahead of base branch._');
  } else {
    const groups = groupChangesByArea(parsedCommits);
    for (const [area, items] of groups) {
      lines.push('', `### ${area}`, '');
      for (const item of items) {
        const typeTag = item.conventional ? `\`${item.type}\` ` : '';
        lines.push(`- ${typeTag}${item.description} (\`${item.commit.shortHash}\`)`);
      }
    }
  }

  // File Stats
  lines.push('', '## File Stats', '');
  if (diffStat.files.length === 0) {
    lines.push('_No file diff statistics available._');
  } else {
    lines.push('| File | Additions | Deletions |');
    lines.push('| --- | ---: | ---: |');
    const sorted = [...diffStat.files].sort(
      (a, b) => b.additions + b.deletions - (a.additions + a.deletions),
    );
    const maxRows = 15;
    for (const f of sorted.slice(0, maxRows)) {
      lines.push(`| \`${f.path}\` | +${f.additions} | -${f.deletions} |`);
    }
    if (sorted.length > maxRows) {
      lines.push(`| _...and ${sorted.length - maxRows} more files_ | | |`);
    }
  }

  // Verification Checklist
  const touchedTests = diffStat.files.some((f) => /\.(?:test|spec)\.|^tests?\//i.test(f.path));
  const touchedDocs = diffStat.files.some((f) => /\.md$|^docs\//i.test(f.path));

  lines.push('', '## Verification Checklist', '');
  lines.push('- [ ] `ship check` passed with zero leaked secrets or conflict markers');
  lines.push('- [ ] Build and typecheck succeed cleanly');
  lines.push(
    touchedTests
      ? '- [x] Automated tests added/updated for these changes'
      : '- [ ] Automated tests added or verified for these changes',
  );
  if (touchedDocs) {
    lines.push('- [x] Documentation updated');
  } else {
    lines.push('- [ ] Documentation updated (if user-facing behavior changed)');
  }
  if (breaking.length > 0) {
    lines.push('- [ ] Migration notes documented for breaking changes');
  }

  const body = `${lines.join('\n')}\n`;
  const markdown = `# ${title}\n\n${body}`;

  return { title, body, markdown };
}
