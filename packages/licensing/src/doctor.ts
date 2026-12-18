import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { canonicalizeJson } from './canonical';
import {
  generateEd25519KeyPair,
  signCanonicalPayload,
  verifyCanonicalPayload,
} from './crypto';
import { ProductLicenseManifestSchema, type ProductLicenseManifest } from './manifest';

export interface DoctorCheck {
  id: string;
  ok: boolean;
  severity: 'error' | 'warn' | 'info';
  message: string;
}

export interface LicenseDoctorReport {
  ok: boolean;
  targetDir: string;
  manifestPath: string | null;
  productCode: string | null;
  checks: DoctorCheck[];
}

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'target',
  '.turbo',
  '.next',
]);

const FORBIDDEN_SECRET_EXTS = ['.key.enc', '.pem', '.p12', '.pfx'];

function scanForCommittedSecrets(rootDir: string): string[] {
  const hits: string[] = [];
  const walk = (dir: string, depth: number) => {
    if (depth > 5) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (
          FORBIDDEN_SECRET_EXTS.some((ext) => lower.endsWith(ext)) ||
          lower.includes('-license-passphrase')
        ) {
          const rel = relative(rootDir, full).replace(/\\/g, '/');
          if (!rel.includes('/test/') && !rel.startsWith('test/') && !rel.includes('fixtures/')) {
            hits.push(rel);
          }
        }
      }
    }
  };
  walk(rootDir, 0);
  return hits;
}

function findRustPublicKeyHex(rootDir: string): string[] {
  const found: string[] = [];
  const walk = (dir: string, depth: number) => {
    if (depth > 5) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile() && entry.name === 'license_public_key.rs') {
        const content = readFileSync(full, 'utf8');
        const m = /PUBKEY_HEX[^"]*"([0-9a-fA-F]{64})"/.exec(content);
        if (m?.[1]) found.push(m[1].toLowerCase());
      }
    }
  };
  walk(rootDir, 0);
  return found;
}

export function runLicenseDoctor(options: {
  targetDir?: string;
  manifestPath?: string;
} = {}): LicenseDoctorReport {
  const targetDir = resolve(options.targetDir || process.cwd());
  const candidateManifest = options.manifestPath
    ? resolve(options.manifestPath)
    : join(targetDir, 'astrake.product.json');

  const checks: DoctorCheck[] = [];
  let parsedManifest: ProductLicenseManifest | null = null;

  if (!existsSync(candidateManifest)) {
    checks.push({
      id: 'manifest.exists',
      ok: false,
      severity: 'error',
      message: `Missing astrake.product.json at ${candidateManifest}`,
    });
  } else {
    try {
      const raw = JSON.parse(readFileSync(candidateManifest, 'utf8')) as unknown;
      const res = ProductLicenseManifestSchema.safeParse(raw);
      if (!res.success) {
        checks.push({
          id: 'manifest.schema',
          ok: false,
          severity: 'error',
          message: `Invalid astrake.product.json: ${res.error.issues.map((i) => i.message).join('; ')}`,
        });
      } else {
        parsedManifest = res.data;
        checks.push({
          id: 'manifest.schema',
          ok: true,
          severity: 'info',
          message: `Valid ProductLicenseManifest for "${res.data.productCode}"`,
        });

        const zeroKey = res.data.publicKeyHex === '0'.repeat(64);
        checks.push({
          id: 'manifest.pubkey_initialized',
          ok: !zeroKey,
          severity: zeroKey ? 'warn' : 'info',
          message: zeroKey
            ? 'publicKeyHex is all zeros (pin your production Ed25519 public key before release)'
            : `Ed25519 publicKeyHex pinned (${res.data.publicKeyHex.slice(0, 12)}...)`,
        });
      }
    } catch (err) {
      checks.push({
        id: 'manifest.parse',
        ok: false,
        severity: 'error',
        message: `Failed parsing manifest JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  // Rust key consistency check
  if (parsedManifest) {
    const rustKeys = findRustPublicKeyHex(targetDir);
    if (rustKeys.length > 0) {
      const mismatch = rustKeys.some((k) => k !== parsedManifest!.publicKeyHex.toLowerCase());
      checks.push({
        id: 'rust.pubkey_match',
        ok: !mismatch,
        severity: mismatch ? 'error' : 'info',
        message: mismatch
          ? 'Rust license_public_key.rs hex does not match astrake.product.json publicKeyHex'
          : 'Rust license_public_key.rs matches astrake.product.json publicKeyHex',
      });
    }
  }

  // Crypto self-test
  const kp = generateEd25519KeyPair();
  const sample = { b: 2, a: 1, nested: { z: true, y: 'ok' } };
  const canon = canonicalizeJson(sample);
  const sig = signCanonicalPayload('ASTRAKE-DOCTOR-TEST-V1:', sample, kp.privateKey);
  const sigOk =
    canon === '{"a":1,"b":2,"nested":{"y":"ok","z":true}}' &&
    verifyCanonicalPayload('ASTRAKE-DOCTOR-TEST-V1:', sample, sig, kp.publicKeyHex);
  checks.push({
    id: 'crypto.self_test',
    ok: sigOk,
    severity: sigOk ? 'info' : 'error',
    message: sigOk
      ? 'Canonical JSON + Ed25519 sign/verify self-test passed'
      : 'Canonical JSON / Ed25519 self-test failed',
  });

  // Secret leak scan
  const leaked = scanForCommittedSecrets(targetDir);
  checks.push({
    id: 'security.no_private_keys_in_repo',
    ok: leaked.length === 0,
    severity: leaked.length === 0 ? 'info' : 'error',
    message:
      leaked.length === 0
        ? 'No private signing keys or passphrases found inside repository'
        : `Forbidden private key artifacts detected in repository: ${leaked.join(', ')}`,
  });

  const ok = checks.every((c) => c.ok || c.severity !== 'error');
  return {
    ok,
    targetDir,
    manifestPath: existsSync(candidateManifest) ? candidateManifest : null,
    productCode: parsedManifest?.productCode ?? null,
    checks,
  };
}
