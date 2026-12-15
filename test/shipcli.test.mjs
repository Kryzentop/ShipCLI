import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  shannonEntropy,
  redactMatch,
  scanDiff,
  scanFiles,
  generateHeuristicCommit,
  generateCommitMessage,
  generateChangelog,
  writeChangelogFile,
  generatePRDescription,
} from '../dist/index.js';

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)));
const CLI_PATH = join(ROOT_DIR, 'dist', 'cli.js');

function makeDiff(filePath, addedLines, removedLines = []) {
  const body = [
    ...removedLines.map((l) => `-${l}`),
    ...addedLines.map((l) => `+${l}`),
  ];
  return [
    `diff --git a/${filePath} b/${filePath}`,
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -1,${Math.max(1, removedLines.length)} +1,${Math.max(1, addedLines.length)} @@`,
    ...body,
    '',
  ].join('\n');
}

function runCliSubprocess(args, cwd) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, NO_COLOR: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return { code: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      code: err.status ?? 1,
      stdout: err.stdout?.toString('utf8') ?? '',
      stderr: err.stderr?.toString('utf8') ?? '',
    };
  }
}

function git(args, cwd) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
  }).trim();
}

// ============================================================================
// 1. Secret & Quality Scanner Tests
// ============================================================================

test('shannonEntropy distinguishes low-entropy text from random tokens', () => {
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaaaaaaaa'), 0);
  assert.ok(shannonEntropy('hello_world_example') < 3.8);
  const randomToken = '9xK2mP7vQ4wR8nL5zJ1cT6bF3yH0dW8s';
  assert.ok(shannonEntropy(randomToken) >= 4.5);
});

test('redactMatch masks middle characters so secrets are never printed in full', () => {
  const fakeAws = 'AKIA' + 'Z9X8C7V6B5N4M3L2';
  const redacted = redactMatch(fakeAws);
  assert.equal(redacted, 'AKIA****M3L2');
  assert.ok(!redacted.includes('Z9X8C7V6'));
});

test('scanDiff detects known secret patterns (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Private Key, generic)', () => {
  // Constructed via concatenation to keep test fixtures synthetic and scanner-safe
  const fakeAwsKey = 'AKIA' + '9X8W7V6U5T4S3R2Q';
  const fakeGhPat = 'ghp_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
  const fakeGhFine = 'github_pat_' + '11ABCDEFG0123456789_xyz9876543210';
  const fakeOpenAI = 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz123456';
  const fakeAnthropic = 'sk-ant-' + 'api03-ZxYvWuTsRqPoNmLkJiHgFeDcBa987654';
  const fakeStripe = 'sk_live_' + '99887766554433221100aabb';
  const fakeSlack = 'xoxb-' + '123456789012-1234567890123-aBcDeFgHiJkLmNoPqRsTuVwX';
  const fakePrivKey = '-----BEGIN RSA ' + 'PRIVATE KEY-----';

  const diff = makeDiff('src/config.ts', [
    `const aws = "${fakeAwsKey}";`,
    `const gh = "${fakeGhPat}";`,
    `const ghFine = "${fakeGhFine}";`,
    `const oai = "${fakeOpenAI}";`,
    `const ant = "${fakeAnthropic}";`,
    `const stripe = "${fakeStripe}";`,
    `const slack = "${fakeSlack}";`,
    fakePrivKey,
    `const db_password = "Sup3r!Prod$Pass99";`,
  ]);

  const result = scanDiff(diff);
  assert.equal(result.hasErrors, true);
  assert.equal(result.errorCount, 9);

  const ruleIds = result.findings.map((f) => f.ruleId);
  assert.ok(ruleIds.includes('secret/aws-access-key'));
  assert.ok(ruleIds.includes('secret/github-token'));
  assert.ok(ruleIds.includes('secret/openai-key'));
  assert.ok(ruleIds.includes('secret/anthropic-key'));
  assert.ok(ruleIds.includes('secret/stripe-live-key'));
  assert.ok(ruleIds.includes('secret/slack-token'));
  assert.ok(ruleIds.includes('secret/private-key'));
  assert.ok(ruleIds.includes('secret/generic-assignment'));

  // Ensure line numbers match added lines 1..9
  assert.deepEqual(
    result.findings.map((f) => f.line),
    [1, 2, 3, 4, 5, 6, 7, 8, 9],
  );
});

test('scanDiff detects high-entropy strings via Shannon entropy', () => {
  const highEntropyVal = '8fK2pQ9xL4mN7vR1cT5zB0wY3hJ6dG2sA9eU4';
  const diff = makeDiff('src/client.ts', [`const headerValue = "${highEntropyVal}";`]);

  const result = scanDiff(diff);
  assert.equal(result.hasErrors, true);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].ruleId, 'secret/high-entropy');
  assert.ok((result.findings[0].entropy ?? 0) >= 4.5);
});

test('scanDiff avoids false positives on placeholders, env vars, URLs, UUIDs, lockfiles, and removed lines', () => {
  const removedSecret = 'AKIA' + '9X8W7V6U5T4S3R2Q';
  const diff = makeDiff(
    'src/settings.ts',
    [
      'const apiKey = "YOUR_API_KEY_HERE";',
      'const password = "example_password_123";',
      'const secret = "${APP_SECRET}";',
      'const token = "<paste-token-here>";',
      'const masked = "****************";',
      'const endpoint = "https://api.example.com/v1/projects/99887766/items";',
      'const requestId = "550e8400-e29b-41d4-a716-446655440000";',
      'const integrity = "sha512-9xK2mP7vQ4wR8nL5zJ1cT6bF3yH0dW8s9xK2mP7v==";',
      'const commitSha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4";',
      'const helperName = "createAuthenticationSessionManagerFactory";',
    ],
    [`const oldKey = "${removedSecret}";`],
  );

  const result = scanDiff(diff);
  assert.equal(result.hasErrors, false);
  assert.equal(result.findings.length, 0);

  // Lockfiles should skip secret/entropy scanning
  const lockDiff = makeDiff('package-lock.json', [
    '"integrity": "8fK2pQ9xL4mN7vR1cT5zB0wY3hJ6dG2sA9eU4"',
  ]);
  const lockResult = scanDiff(lockDiff);
  assert.equal(lockResult.findings.length, 0);
});

test('scanDiff detects debug artifacts, merge conflict markers, and sensitive files', () => {
  const diff = makeDiff('src/app.ts', [
    'export function run() {',
    '  debugger;',
    '  // TODO(nocommit): remove temp bypass',
    '<<<<<<< HEAD',
    '  return 1;',
    '=======',
    '  return 2;',
    '>>>>>>> feature',
    '}',
  ]);

  const result = scanDiff(diff, {
    filePaths: ['.env', '.env.example', 'certs/server.pem', 'keys/app.p12', 'tls.key'],
  });

  const ruleIds = result.findings.map((f) => f.ruleId);
  assert.ok(ruleIds.includes('debug/debugger-statement'));
  assert.ok(ruleIds.includes('debug/nocommit-marker'));
  assert.ok(ruleIds.includes('conflict/merge-marker'));

  const sensitiveFiles = result.findings
    .filter((f) => f.ruleId === 'file/sensitive-file')
    .map((f) => f.file);
  assert.deepEqual(sensitiveFiles, ['.env', 'certs/server.pem', 'keys/app.p12', 'tls.key']);
  assert.ok(!sensitiveFiles.includes('.env.example'));
});

test('scanFiles warns on oversized files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipcli-size-'));
  try {
    writeFileSync(join(dir, 'big.bin'), Buffer.alloc(2048, 1));
    const findings = scanFiles(['big.bin'], { cwd: dir, maxFileSizeBytes: 1024 });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'file/large-file');
    assert.equal(findings[0].severity, 'warning');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Conventional Commit Generator Tests
// ============================================================================

test('generateHeuristicCommit infers feat, fix, docs, test, ci, build, refactor & scopes', () => {
  // feat with new module + exported function
  const featDiff = makeDiff('src/scanner.ts', ['export function scanDiff() { return true; }']);
  const feat = generateHeuristicCommit(featDiff, [
    { path: 'src/scanner.ts', status: 'A', additions: 10, deletions: 0 },
  ]);
  assert.equal(feat.type, 'feat');
  assert.equal(feat.scope, 'scanner');
  assert.match(feat.subject, /^feat\(scanner\): /);
  assert.ok(feat.message.includes('Add exports: scanDiff'));

  // docs
  const docs = generateHeuristicCommit(makeDiff('README.md', ['# Docs']), [
    { path: 'README.md', status: 'M', additions: 5, deletions: 1 },
  ]);
  assert.equal(docs.type, 'docs');
  assert.equal(docs.scope, 'readme');

  // test
  const testCommit = generateHeuristicCommit(makeDiff('test/scanner.test.mjs', ['test()']), [
    { path: 'test/scanner.test.mjs', status: 'A', additions: 20, deletions: 0 },
  ]);
  assert.equal(testCommit.type, 'test');
  assert.equal(testCommit.scope, 'scanner');

  // ci
  const ciCommit = generateHeuristicCommit(makeDiff('.github/workflows/ci.yml', ['name: CI']), [
    { path: '.github/workflows/ci.yml', status: 'A', additions: 15, deletions: 0 },
  ]);
  assert.equal(ciCommit.type, 'ci');
  assert.equal(ciCommit.scope, 'ci');

  // build
  const buildCommit = generateHeuristicCommit(makeDiff('tsconfig.json', ['"strict": true']), [
    { path: 'tsconfig.json', status: 'M', additions: 1, deletions: 1 },
  ]);
  assert.equal(buildCommit.type, 'build');

  // fix inferred from diff guard/fix signal
  const fixDiff = makeDiff('src/auth/token.ts', ['// fix null check fallback for expired session']);
  const fixCommit = generateHeuristicCommit(fixDiff, [
    { path: 'src/auth/token.ts', status: 'M', additions: 4, deletions: 1 },
  ]);
  assert.equal(fixCommit.type, 'fix');
  assert.equal(fixCommit.scope, 'auth');

  // refactor
  const refactorCommit = generateHeuristicCommit(
    makeDiff('src/git.ts', ['const clean = true;'], ['const old = false;']),
    [{ path: 'src/git.ts', status: 'M', additions: 12, deletions: 11 }],
  );
  assert.equal(refactorCommit.type, 'refactor');
  assert.equal(refactorCommit.scope, 'git');
});

test('generateCommitMessage supports optional LLM enhancement via OpenAI-compatible endpoint', async () => {
  const diff = makeDiff('src/cache.ts', ['export function createCache() {}']);
  const files = [{ path: 'src/cache.ts', status: 'A', additions: 10, deletions: 0 }];

  let capturedUrl = '';
  let capturedAuth = '';

  const mockFetch = async (url, init) => {
    capturedUrl = String(url);
    capturedAuth = init?.headers?.Authorization ?? '';
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content:
                '```text\nfeat(cache): introduce in-memory LRU cache\n\n- Add createCache helper with TTL eviction\n```',
            },
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  };

  const result = await generateCommitMessage(diff, files, {
    useLLM: true,
    llm: {
      url: 'https://api.example.com/v1',
      apiKey: 'mock-bearer-token',
      model: 'gpt-4o-mini',
      fetchImpl: mockFetch,
    },
  });

  assert.equal(capturedUrl, 'https://api.example.com/v1/chat/completions');
  assert.equal(capturedAuth, 'Bearer mock-bearer-token');
  assert.equal(result.source, 'llm');
  assert.equal(result.type, 'feat');
  assert.equal(result.scope, 'cache');
  assert.equal(result.subject, 'feat(cache): introduce in-memory LRU cache');
  assert.ok(result.message.includes('- Add createCache helper with TTL eviction'));
});

// ============================================================================
// 3. Changelog & PR Description Tests
// ============================================================================

test('generateChangelog groups commits into Keep-a-Changelog Markdown and writes cleanly', () => {
  const commits = [
    {
      hash: '1111111abcdef',
      shortHash: '1111111',
      subject: 'feat(scanner)!: drop legacy regex engine',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
    {
      hash: '2222222abcdef',
      shortHash: '2222222',
      subject: 'feat(commit): add Ollama endpoint support',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
    {
      hash: '3333333abcdef',
      shortHash: '3333333',
      subject: 'fix(git): handle repositories with unborn HEAD',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
    {
      hash: '4444444abcdef',
      shortHash: '4444444',
      subject: 'docs: add pre-commit hook guide',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
    {
      hash: '5555555abcdef',
      shortHash: '5555555',
      subject: 'chore(deps): bump typescript to 5.7',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
  ];

  const md = generateChangelog(commits, { version: '1.2.0', date: '2026-12-15', fromRef: 'v1.1.0' });
  assert.ok(md.includes('## [1.2.0] - 2026-12-15'));
  assert.ok(md.includes('### Breaking Changes'));
  assert.ok(md.includes('### Added'));
  assert.ok(md.includes('### Fixed'));
  assert.ok(md.includes('### Documentation'));
  assert.ok(md.includes('### Maintenance'));
  assert.ok(md.includes('**commit**: add Ollama endpoint support (`2222222`)'));

  // Test creating and prepending to CHANGELOG.md
  const dir = mkdtempSync(join(tmpdir(), 'shipcli-changelog-'));
  try {
    const firstPath = writeChangelogFile(md, { cwd: dir });
    const content1 = readFileSync(firstPath, 'utf8');
    assert.ok(content1.startsWith('# Changelog'));
    assert.ok(content1.includes('## [1.2.0] - 2026-12-15'));

    const nextSection = '## [1.3.0] - 2026-12-20\n\n### Added\n\n- new feature (`9999999`)\n';
    writeChangelogFile(nextSection, { cwd: dir });
    const content2 = readFileSync(firstPath, 'utf8');
    assert.ok(content2.indexOf('## [1.3.0]') < content2.indexOf('## [1.2.0]'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('generatePRDescription produces structured title, summary, areas, stats, and checklist', () => {
  const commits = [
    {
      hash: 'aaaaaaa1111',
      shortHash: 'aaaaaaa',
      subject: 'feat(scanner): add Shannon entropy detection',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
    {
      hash: 'bbbbbbb2222',
      shortHash: 'bbbbbbb',
      subject: 'test(scanner): cover high-entropy tokens',
      body: '',
      author: 'Edgar',
      date: '2026-12-15',
    },
  ];
  const diffStat = {
    filesChanged: 2,
    insertions: 95,
    deletions: 12,
    files: [
      { path: 'src/scanner.ts', additions: 60, deletions: 12 },
      { path: 'test/scanner.test.mjs', additions: 35, deletions: 0 },
    ],
  };

  const draft = generatePRDescription(commits, diffStat, {
    branch: 'feat/entropy-scanner',
    baseBranch: 'main',
  });

  assert.equal(draft.title, 'feat: entropy scanner');
  assert.ok(draft.markdown.includes('## Summary'));
  assert.ok(draft.markdown.includes('**2 commits** across **2 files** (`+95` / `-12`)'));
  assert.ok(draft.markdown.includes('## Changes by Area'));
  assert.ok(draft.markdown.includes('### Scope: `scanner`'));
  assert.ok(draft.markdown.includes('## File Stats'));
  assert.ok(draft.markdown.includes('| `src/scanner.ts` | +60 | -12 |'));
  assert.ok(draft.markdown.includes('## Verification Checklist'));
  assert.ok(draft.markdown.includes('- [x] Automated tests added/updated for these changes'));
});

// ============================================================================
// 4. End-to-End CLI Tests in a Real Temporary Git Repository
// ============================================================================

test('End-to-end CLI workflow inside a real temporary git repo', () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'shipcli-e2e-'));

  try {
    // 1. Help & Version
    const ver = runCliSubprocess(['--version'], repoDir);
    assert.equal(ver.code, 0);
    assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);

    const help = runCliSubprocess(['--help'], repoDir);
    assert.equal(help.code, 0);
    assert.ok(help.stdout.includes('ShipCLI'));
    assert.ok(help.stdout.includes('check'));
    assert.ok(help.stdout.includes('commit'));
    assert.ok(help.stdout.includes('changelog'));
    assert.ok(help.stdout.includes('pr'));

    // 2. Initialize real git repo
    git(['init', '-b', 'main'], repoDir);
    git(['config', 'user.name', 'Test User'], repoDir);
    git(['config', 'user.email', 'test@example.com'], repoDir);

    mkdirSync(join(repoDir, 'src'), { recursive: true });
    writeFileSync(
      join(repoDir, 'src', 'math.ts'),
      'export function add(a: number, b: number): number {\n  return a + b;\n}\n',
    );
    git(['add', 'src/math.ts'], repoDir);

    // 3. `ship check` passes on clean staged code
    const cleanCheck = runCliSubprocess(['check'], repoDir);
    assert.equal(cleanCheck.code, 0);
    assert.ok(cleanCheck.stdout.includes('ShipCLI check passed'));

    // 4. `ship commit --apply` commits staged code with a Conventional Commit
    const applyCommit = runCliSubprocess(['commit', '--apply'], repoDir);
    assert.equal(applyCommit.code, 0);
    assert.ok(applyCommit.stdout.includes('feat(math):'));
    assert.ok(applyCommit.stdout.includes('Committed staged changes'));

    const firstMsg = git(['log', '-1', '--pretty=%s'], repoDir);
    assert.match(firstMsg, /^feat\(math\): /);

    // Tag v0.1.0 so we can test `ship changelog --from v0.1.0`
    git(['tag', 'v0.1.0'], repoDir);

    // 5. Stage a leaked secret and confirm `ship check` exits 1 & `--json` reports properly
    const leakedKey = 'AKIA' + '1234567890ABCDEF';
    writeFileSync(
      join(repoDir, 'src', 'leak.ts'),
      `export const awsKey = "${leakedKey}";\n`,
    );
    git(['add', 'src/leak.ts'], repoDir);

    const secretCheck = runCliSubprocess(['check', '--json'], repoDir);
    assert.equal(secretCheck.code, 1);
    const parsedJson = JSON.parse(secretCheck.stdout);
    assert.equal(parsedJson.ok, false);
    assert.equal(parsedJson.errorCount, 1);
    assert.equal(parsedJson.findings[0].ruleId, 'secret/aws-access-key');
    assert.ok(!secretCheck.stdout.includes(leakedKey), 'Must never leak raw secret in JSON output');

    // Clean up leaked file
    git(['reset', 'HEAD', 'src/leak.ts'], repoDir);
    rmSync(join(repoDir, 'src', 'leak.ts'));

    // 6. Test `ship check --all` catches untracked `.env`
    writeFileSync(join(repoDir, '.env'), 'DATABASE_URL=postgres://localhost/app\n');
    const allCheck = runCliSubprocess(['check', '--all', '--json'], repoDir);
    assert.equal(allCheck.code, 1);
    const allJson = JSON.parse(allCheck.stdout);
    assert.ok(allJson.findings.some((f) => f.ruleId === 'file/sensitive-file' && f.file === '.env'));
    rmSync(join(repoDir, '.env'));

    // 7. Create a feature branch, add commits, test `ship pr` and `ship changelog --write`
    git(['checkout', '-b', 'feat/subtract-helper'], repoDir);
    writeFileSync(
      join(repoDir, 'src', 'math.ts'),
      'export function add(a: number, b: number): number {\n  return a + b;\n}\n\nexport function subtract(a: number, b: number): number {\n  return a - b;\n}\n',
    );
    git(['add', 'src/math.ts'], repoDir);
    const prCommit1 = runCliSubprocess(['commit', '--apply'], repoDir);
    assert.equal(prCommit1.code, 0);

    writeFileSync(join(repoDir, 'README.md'), '# Math Library\n\nSupports add and subtract.\n');
    git(['add', 'README.md'], repoDir);
    const prCommit2 = runCliSubprocess(['commit', '--apply'], repoDir);
    assert.equal(prCommit2.code, 0);

    // Run `ship pr --base main`
    const prOut = runCliSubprocess(['pr', '--base', 'main'], repoDir);
    assert.equal(prOut.code, 0);
    assert.ok(prOut.stdout.includes('# feat: subtract helper'));
    assert.ok(prOut.stdout.includes('## Summary'));
    assert.ok(prOut.stdout.includes('## File Stats'));
    assert.ok(prOut.stdout.includes('`src/math.ts`'));
    assert.ok(prOut.stdout.includes('- [x] Documentation updated'));

    // Run `ship changelog --from v0.1.0 --write`
    const chOut = runCliSubprocess(['changelog', '--from', 'v0.1.0', '--write'], repoDir);
    assert.equal(chOut.code, 0);
    const changelogFile = readFileSync(join(repoDir, 'CHANGELOG.md'), 'utf8');
    assert.ok(changelogFile.includes('# Changelog'));
    assert.ok(changelogFile.includes('### Added'));
    assert.ok(changelogFile.includes('### Documentation'));
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
});
