import { existsSync, statSync } from 'node:fs';
import { basename, extname, resolve } from 'node:path';

export type Severity = 'error' | 'warning';
export type FindingCategory = 'secret' | 'debug' | 'conflict' | 'sensitive-file';

export interface Finding {
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  file: string;
  line: number;
  message: string;
  matchPreview: string;
  entropy?: number;
}

export interface ScanResult {
  findings: Finding[];
  filesScanned: number;
  linesScanned: number;
  errorCount: number;
  warningCount: number;
  hasErrors: boolean;
}

export interface ScanOptions {
  /** Additional changed file paths to inspect for sensitive names or large sizes. */
  filePaths?: string[];
  /** Working directory used to resolve file sizes on disk. */
  cwd?: string;
  /** Maximum file size in bytes before emitting a warning (default 5 MB). */
  maxFileSizeBytes?: number;
  /** Minimum Shannon entropy threshold for generic high-entropy string detection (default 4.5). */
  entropyThreshold?: number;
}

interface SecretRule {
  id: string;
  message: string;
  pattern: RegExp;
  group?: number;
  allowPlaceholderCheck?: boolean;
}

const DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB
const DEFAULT_ENTROPY_THRESHOLD = 4.5;

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'bun.lock',
  'Cargo.lock',
  'Gemfile.lock',
  'poetry.lock',
  'composer.lock',
  'go.sum',
]);

const SENSITIVE_EXTENSIONS = new Set(['.pem', '.p12', '.pfx', '.key', '.jks', '.keystore']);

const SENSITIVE_FILENAMES = new Set([
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  'credentials.json',
  'service-account.json',
  '.htpasswd',
  '.pgpass',
  '.netrc',
]);

const SAFE_ENV_SUFFIXES = ['.example', '.sample', '.template', '.dist', '.schema'];

const SECRET_RULES: SecretRule[] = [
  {
    id: 'secret/aws-access-key',
    message: 'AWS Access Key ID detected',
    pattern: /(?:^|[^A-Z0-9])(A(?:KIA|SIA|IDA|ROA)[0-9A-Z]{16})(?:[^A-Z0-9]|$)/,
    group: 1,
  },
  {
    id: 'secret/aws-secret-key',
    message: 'AWS Secret Access Key assignment detected',
    pattern:
      /aws[_-]?secret[_-]?(?:access[_-]?)?key\s*[:=]\s*['"`]?([A-Za-z0-9/+=]{40})['"`]?/i,
    group: 1,
    allowPlaceholderCheck: true,
  },
  {
    id: 'secret/github-token',
    message: 'GitHub Personal Access Token or fine-grained token detected',
    pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    group: 1,
  },
  {
    id: 'secret/anthropic-key',
    message: 'Anthropic API key detected',
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/,
    group: 1,
  },
  {
    id: 'secret/openai-key',
    message: 'OpenAI API key detected',
    pattern: /\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})\b/,
    group: 1,
    allowPlaceholderCheck: true,
  },
  {
    id: 'secret/stripe-live-key',
    message: 'Stripe live API key detected',
    pattern: /\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b/,
    group: 1,
  },
  {
    id: 'secret/slack-token',
    message: 'Slack token detected',
    pattern: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/,
    group: 1,
  },
  {
    id: 'secret/slack-webhook',
    message: 'Slack incoming webhook URL detected',
    pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/,
    group: 1,
  },
  {
    id: 'secret/google-api-key',
    message: 'Google API key detected',
    pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/,
    group: 1,
  },
  {
    id: 'secret/private-key',
    message: 'Private key block header detected',
    pattern: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)/,
    group: 1,
  },
  {
    id: 'secret/generic-assignment',
    message: 'Hardcoded secret or credential assignment detected',
    pattern:
      /(?:^|[\s{,(])(?:export\s+)?(?:const|let|var)?\s*['"`]?(?:[a-zA-Z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|bearer[_-]?token))['"`]?\s*[:=]\s*(['"`])([^'"`\r\n]{8,})\1/i,
    group: 2,
    allowPlaceholderCheck: true,
  },
];

const PLACEHOLDER_INDICATORS = [
  'example',
  'placeholder',
  'changeme',
  'change_me',
  'your_',
  'your-',
  'replace_me',
  'replace-me',
  'insert_',
  'dummy',
  'sample',
  'fake',
  'mock',
  'redacted',
  'undefined',
  'localhost',
  'not_a_real',
  'todo',
];

/**
 * Calculates the Shannon entropy (in bits per character) of a string.
 */
export function shannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Redacts a detected secret so full credentials are never printed in terminal or CI logs.
 */
export function redactMatch(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) {
    return `${trimmed.slice(0, 2)}****`;
  }
  if (trimmed.startsWith('-----BEGIN')) {
    return trimmed;
  }
  return `${trimmed.slice(0, 4)}****${trimmed.slice(-4)}`;
}

export function isLikelyPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;

  // Environment variable references or template placeholders
  if (
    trimmed.startsWith('$') ||
    trimmed.startsWith('${') ||
    trimmed.includes('process.env') ||
    (trimmed.startsWith('<') && trimmed.endsWith('>')) ||
    (trimmed.startsWith('{{') && trimmed.endsWith('}}'))
  ) {
    return true;
  }

  // Repeated characters like ******** or xxxxxxxx or 00000000
  if (/^(.)\1{5,}$/.test(trimmed)) {
    return true;
  }

  const lower = trimmed.toLowerCase();
  if (PLACEHOLDER_INDICATORS.some((indicator) => lower.includes(indicator))) {
    return true;
  }

  // Simple all-caps snake_case env var name like MY_API_KEY
  if (/^[A-Z][A-Z0-9_]{3,}$/.test(trimmed) && trimmed.includes('_')) {
    return true;
  }

  return false;
}

function isIgnorableHighEntropyToken(token: string, fullLine: string): boolean {
  if (token.length < 24 || token.length > 160) return true;
  if (isLikelyPlaceholder(token)) return true;

  // URLs, file paths, or import/require statements
  if (
    /^https?:\/\//i.test(token) ||
    /^data:/i.test(token) ||
    token.includes('://') ||
    /^\s*(?:import|export|from)\b/.test(fullLine)
  ) {
    return true;
  }

  // File paths with multiple slashes and common extensions
  if (token.includes('/') && /\.(?:ts|js|mjs|cjs|json|md|css|html|svg|png|jpg|yml|yaml)$/.test(token)) {
    return true;
  }

  // Standard UUID v4 / GUID
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) {
    return true;
  }

  // Subresource integrity hashes (sha256-..., sha384-..., sha512-...)
  if (/^sha(?:256|384|512)-[A-Za-z0-9+/=]+$/.test(token)) {
    return true;
  }

  // Pure git commit SHA (40 lowercase hex chars) without secret context
  if (/^[0-9a-f]{40}$/.test(token) && !/(?:secret|token|key|pass|auth)/i.test(fullLine)) {
    return true;
  }

  // Require at least 3 character classes (lower, upper, digit, symbol) to avoid flagging long prose/identifiers
  let classes = 0;
  if (/[a-z]/.test(token)) classes++;
  if (/[A-Z]/.test(token)) classes++;
  if (/[0-9]/.test(token)) classes++;
  if (/[+/=_-]/.test(token)) classes++;
  if (classes < 3) return true;

  // Must contain at least one digit (avoids flagging long PascalCase/camelCase code identifiers)
  if (!/[0-9]/.test(token)) return true;

  // Avoid flagging paths with spaces (not a single token)
  if (/\s/.test(token)) return true;

  return false;
}

function isSensitiveFilePath(filePath: string): { sensitive: boolean; reason?: string } {
  const name = basename(filePath);
  const lowerName = name.toLowerCase();
  const ext = extname(lowerName);

  if (lowerName === '.env' || lowerName.startsWith('.env.')) {
    const isSafeTemplate = SAFE_ENV_SUFFIXES.some((suffix) => lowerName.endsWith(suffix));
    if (!isSafeTemplate) {
      return {
        sensitive: true,
        reason: `Sensitive environment file '${name}' should not be committed`,
      };
    }
  }

  if (SENSITIVE_EXTENSIONS.has(ext)) {
    return {
      sensitive: true,
      reason: `Sensitive certificate/key file '${name}' (${ext}) detected`,
    };
  }

  if (SENSITIVE_FILENAMES.has(lowerName)) {
    return {
      sensitive: true,
      reason: `Sensitive credential/key file '${name}' detected`,
    };
  }

  return { sensitive: false };
}

function scanAddedLine(
  file: string,
  lineNumber: number,
  content: string,
  entropyThreshold: number,
): Finding[] {
  const findings: Finding[] = [];
  const fileName = basename(file);

  // 1. Git merge conflict markers
  if (/^(?:<{7}(?:\s|$)|={7}$|>{7}(?:\s|$))/.test(content)) {
    findings.push({
      ruleId: 'conflict/merge-marker',
      category: 'conflict',
      severity: 'error',
      file,
      line: lineNumber,
      message: 'Unresolved Git merge conflict marker detected',
      matchPreview: content.trim().slice(0, 40),
    });
    return findings;
  }

  // 2. Debug artifacts (skip documentation markdown files where examples mention these markers)
  const isDocFile = /\.(?:md|mdx|rst)$/i.test(fileName);
  if (!isDocFile) {
    if (/(?:^|[\s;{}()])debugger\s*;?(?:\s*(?:\/\/.*|\/\*.*\*\/)?)?$/.test(content)) {
      findings.push({
        ruleId: 'debug/debugger-statement',
        category: 'debug',
        severity: 'warning',
        file,
        line: lineNumber,
        message: 'Leftover `debugger` statement detected',
        matchPreview: content.trim().slice(0, 60),
      });
    }

    if (/\b(?:TODO|FIXME)\s*\(\s*nocommit\s*\)/i.test(content) || /\bNOCOMMIT\b/.test(content)) {
      findings.push({
        ruleId: 'debug/nocommit-marker',
        category: 'debug',
        severity: 'error',
        file,
        line: lineNumber,
        message: 'Explicit nocommit marker detected',
        matchPreview: content.trim().slice(0, 60),
      });
    }
  }

  // Skip secret/entropy scanning inside lockfiles (hashes/integrity fields)
  if (LOCKFILE_NAMES.has(fileName)) {
    return findings;
  }

  // 3. Known secret patterns
  let matchedSecret = false;
  for (const rule of SECRET_RULES) {
    const match = rule.pattern.exec(content);
    if (!match) continue;
    const captured = (rule.group ? match[rule.group] : match[0]) ?? match[0];
    if (rule.allowPlaceholderCheck && isLikelyPlaceholder(captured)) {
      continue;
    }
    matchedSecret = true;
    findings.push({
      ruleId: rule.id,
      category: 'secret',
      severity: 'error',
      file,
      line: lineNumber,
      message: rule.message,
      matchPreview: redactMatch(captured),
    });
    break;
  }

  // 4. High-entropy string detection (Shannon entropy)
  if (!matchedSecret) {
    const quotedRegex = /(['"`])([A-Za-z0-9+/=_-]{24,160})\1/g;
    let match: RegExpExecArray | null;
    while ((match = quotedRegex.exec(content)) !== null) {
      const candidate = match[2];
      if (!candidate || isIgnorableHighEntropyToken(candidate, content)) {
        continue;
      }
      const entropy = shannonEntropy(candidate);
      if (entropy >= entropyThreshold) {
        findings.push({
          ruleId: 'secret/high-entropy',
          category: 'secret',
          severity: 'error',
          file,
          line: lineNumber,
          message: `High-entropy string detected (Shannon entropy ${entropy.toFixed(2)} bits/char)`,
          matchPreview: redactMatch(candidate),
          entropy: Number(entropy.toFixed(2)),
        });
        break;
      }
    }
  }

  return findings;
}

/**
 * Inspects file paths for sensitive filenames/extensions and oversized files.
 */
export function scanFiles(filePaths: string[], options?: ScanOptions): Finding[] {
  const findings: Finding[] = [];
  const cwd = options?.cwd;
  const maxBytes = options?.maxFileSizeBytes ?? DEFAULT_MAX_FILE_BYTES;
  const seen = new Set<string>();

  for (const filePath of filePaths) {
    if (!filePath || seen.has(filePath)) continue;
    seen.add(filePath);

    const check = isSensitiveFilePath(filePath);
    if (check.sensitive) {
      findings.push({
        ruleId: 'file/sensitive-file',
        category: 'sensitive-file',
        severity: 'error',
        file: filePath,
        line: 0,
        message: check.reason ?? `Sensitive file '${filePath}' detected`,
        matchPreview: basename(filePath),
      });
    }

    if (cwd) {
      const absPath = resolve(cwd, filePath);
      if (existsSync(absPath)) {
        try {
          const stat = statSync(absPath);
          if (stat.isFile() && stat.size > maxBytes) {
            const sizeMb = (stat.size / (1024 * 1024)).toFixed(2);
            findings.push({
              ruleId: 'file/large-file',
              category: 'sensitive-file',
              severity: 'warning',
              file: filePath,
              line: 0,
              message: `Large file detected (${sizeMb} MB exceeds ${(maxBytes / (1024 * 1024)).toFixed(1)} MB threshold)`,
              matchPreview: `${sizeMb} MB`,
            });
          }
        } catch {
          // File may be deleted or inaccessible; skip size check
        }
      }
    }
  }

  return findings;
}

/**
 * Scans a unified Git diff (and optional changed file list) for leaked secrets,
 * debug artifacts, conflict markers, and sensitive/large files.
 */
export function scanDiff(diffText: string, options?: ScanOptions): ScanResult {
  const entropyThreshold = options?.entropyThreshold ?? DEFAULT_ENTROPY_THRESHOLD;
  const findings: Finding[] = [];
  const scannedFiles = new Set<string>();
  let linesScanned = 0;

  let currentFile = '';
  let currentNewLine = 0;
  let inHunk = false;

  const lines = diffText.split(/\r?\n/);

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      inHunk = false;
      const match = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      if (match?.[2]) {
        currentFile = match[2];
        scannedFiles.add(currentFile);
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      const target = line.slice(4).trim();
      if (target === '/dev/null') {
        currentFile = '';
      } else {
        currentFile = target.startsWith('b/') ? target.slice(2) : target;
        scannedFiles.add(currentFile);
      }
      continue;
    }

    if (line.startsWith('--- ')) {
      continue;
    }

    if (line.startsWith('@@ ')) {
      const hunkMatch = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
      if (hunkMatch?.[1]) {
        currentNewLine = Number.parseInt(hunkMatch[1], 10);
        inHunk = true;
      }
      continue;
    }

    if (!inHunk || !currentFile) continue;

    if (line.startsWith('+')) {
      const addedContent = line.slice(1);
      linesScanned++;
      const lineFindings = scanAddedLine(
        currentFile,
        currentNewLine,
        addedContent,
        entropyThreshold,
      );
      findings.push(...lineFindings);
      currentNewLine++;
    } else if (line.startsWith(' ')) {
      currentNewLine++;
    }
    // Deleted lines (`-`) and `\ No newline at end of file` do not advance currentNewLine
  }

  const allFiles = new Set<string>(scannedFiles);
  if (options?.filePaths) {
    for (const f of options.filePaths) {
      allFiles.add(f);
    }
  }

  const fileFindings = scanFiles(Array.from(allFiles), options);
  findings.unshift(...fileFindings);

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    findings,
    filesScanned: allFiles.size,
    linesScanned,
    errorCount,
    warningCount,
    hasErrors: errorCount > 0,
  };
}
