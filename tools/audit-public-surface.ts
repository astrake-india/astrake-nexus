import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';

const ROOT = resolve(import.meta.dir, '..');

// Construct forbidden tokens dynamically so this audit file itself never false-positives
const FORBIDDEN_TOKENS = [
  ['nexus.', 'astrake.com'].join(''),
  ['nexus.', 'astrake.in'].join(''),
  ['downloads.', 'astrake.com'].join(''),
  ['updates.', 'astrake.com'].join(''),
  ['_astrake_', 'upload'].join(''),
  ['aa', 'panel'].join(''),
  ['.astrake', '-keys'].join(''),
  ['apps/', 'portal'].join(''),
  ['nexus-', 'portal'].join(''),
  ['update-', 'edge'].join(''),
  ['ASTRAKE_PRODUCTS_', 'CONFIG'].join(''),
  ['ASTRAKE_UPLOAD', '_'].join(''),
  ['X-Astrake', '-'].join(''),
  ['1-upload-releases', '-first'].join(''),
  ['2-upload-channels', '-second'].join(''),
  ['upload', 'Hmac'].join(''),
  ['signUpload', 'Request'].join(''),
  ['wac', 'lic'].join(''),
  ['wac', 'req'].join(''),
  ['are', 'nea'].join(''),
  ['arn', 'lic'].join(''),
  ['arn', 'req'].join(''),
  ['wac-', 'audiod'].join(''),
  ['wac-', 'server'].join(''),
  ['wac-', 'desktop'].join(''),
  ['dris', 'va'].join(''),
  ['drv', 'lic'].join(''),
  ['drv', 'req'].join(''),
  ['xo', 'is'].join(''),
  ['aur', 'uvi'].join(''),
  ['med', 'core'].join(''),
].map((s) => s.toLowerCase());

const SKIP_DIRS = new Set(['node_modules', '.git', 'target', '.turbo']);

function scanDirectory(dir: string, labelPrefix: string, findings: string[]): void {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(ent.name)) continue;
    const full = join(dir, ent.name);
    if (ent.isDirectory()) {
      scanDirectory(full, labelPrefix, findings);
    } else if (ent.isFile()) {
      const rel = relative(dir === ROOT ? ROOT : dir, full).replace(/\\/g, '/');
      if (ent.name === 'bun.lock' || ent.name === 'Cargo.lock' || ent.name.endsWith('.tgz')) continue;
      if (labelPrefix === 'repo' && full === resolve(ROOT, 'tools', 'audit-public-surface.ts')) continue;
      const buf = readFileSync(full);
      if (buf.includes(0)) continue; // skip binaries
      const lower = buf.toString('utf8').toLowerCase();
      for (const token of FORBIDDEN_TOKENS) {
        if (lower.includes(token)) {
          findings.push(`[${labelPrefix}] ${relative(ROOT, full).replace(/\\/g, '/')} contains "${token}"`);
        }
      }
    }
  }
}

async function packAndScanPackage(pkgDirRel: string, findings: string[]): Promise<void> {
  const pkgDir = join(ROOT, pkgDirRel);
  const proc = Bun.spawn([process.execPath, 'pm', 'pack'], {
    cwd: pkgDir,
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [code, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  if (code !== 0) {
    throw new Error(`bun pm pack failed in ${pkgDirRel}: ${stderr}`);
  }
  const tgzName = readdirSync(pkgDir).find((f) => f.endsWith('.tgz'));
  if (!tgzName) {
    throw new Error(`No .tgz created by bun pm pack in ${pkgDirRel} (stdout=${stdout})`);
  }
  const tgzPath = join(pkgDir, tgzName);
  const extractDir = mkdtempSync(join(tmpdir(), 'astrake-pack-audit-'));
  try {
    const tarProc = Bun.spawn(['tar', '-xzf', tgzPath, '-C', extractDir], {
      stdout: 'pipe',
      stderr: 'pipe',
    });
    if ((await tarProc.exited) !== 0) {
      throw new Error(`Failed extracting ${tgzPath}`);
    }
    const pkgSubdir = existsSync(join(extractDir, 'package')) ? join(extractDir, 'package') : extractDir;
    const walkTar = (d: string) => {
      for (const ent of readdirSync(d, { withFileTypes: true })) {
        const full = join(d, ent.name);
        if (ent.isDirectory()) walkTar(full);
        else if (ent.isFile()) {
          const buf = readFileSync(full);
          if (buf.includes(0)) continue;
          const lower = buf.toString('utf8').toLowerCase();
          for (const token of FORBIDDEN_TOKENS) {
            if (lower.includes(token)) {
              findings.push(`[npm:${pkgDirRel}] ${relative(extractDir, full).replace(/\\/g, '/')} contains "${token}"`);
            }
          }
        }
      }
    };
    walkTar(pkgSubdir);
  } finally {
    rmSync(extractDir, { recursive: true, force: true });
    try {
      unlinkSync(tgzPath);
    } catch {
      // ignore
    }
  }
}

async function main(): Promise<void> {
  const findings: string[] = [];
  scanDirectory(ROOT, 'repo', findings);
  await packAndScanPackage('packages/licensing', findings);
  await packAndScanPackage('packages/mcp', findings);

  if (findings.length > 0) {
    console.error('❌ Public surface audit FAILED:\n' + findings.map((f) => `  - ${f}`).join('\n'));
    process.exit(1);
  }
  console.log('Public surface & npm tarball audit PASSED (0 internal artifacts or forbidden identifiers).');
}

await main();
