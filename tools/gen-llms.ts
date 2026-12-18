import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import * as licensingExports from '../packages/licensing/src/index';

const ROOT = resolve(import.meta.dir, '..');
const version = readFileSync(join(ROOT, 'VERSION'), 'utf8').trim();
const checkOnly = process.argv.includes('--check');

function extractExportNames(): string[] {
  return Object.keys(licensingExports).sort();
}

function buildLlmsTxt(exportsList: string[]): string {
  return `# @astrake/licensing & astrake-license-guard (v${version})

> Multi-product RFC 8032 Ed25519 air-gapped licensing SDK, SMBIOS + OS Machine ID hardware binding, multi-anchor HMAC clock-rollback guard, Rust verification crate, and AI agent development tooling.

## Packages & Crates
- npm: \`@astrake/licensing\` (CLI: \`astrake-license\`)
- npm (dev MCP): \`@astrake/nexus-mcp\` (binary: \`astrake-nexus-mcp\`)
- crates.io: \`astrake-license-guard\`

## Verified TypeScript Exports (\`${exportsList.length}\`)
${exportsList.map((e) => `- \`${e}\``).join('\n')}

## CLI Commands (\`astrake-license\`)
- \`astrake-license init --product <code> [--rust] [--dir <path>] [--json]\`
- \`astrake-license verify [--manifest ./astrake.product.json] (--license <file> | --token <token>) [--json]\`
- \`astrake-license inspect <token-or-file> [--json]\`
- \`astrake-license dev-token [--manifest ./astrake.product.json] [--entitlements <json>] [--json]\`
- \`astrake-license doctor [--dir <path>] [--manifest <path>] [--json]\`

## Security Invariants
- Private Ed25519 signing keys MUST NEVER enter source control or published packages.
- \`@astrake/nexus-mcp\` strictly blocks access to private signing keys, \`.key.enc\`, \`.pem\`, and passphrases.
`;
}

function buildLlmsFullTxt(exportsList: string[]): string {
  const manifestSchema = readFileSync(
    join(ROOT, 'packages/licensing/schemas/product-license.schema.json'),
    'utf8',
  ).trim();
  const signedSchema = readFileSync(
    join(ROOT, 'packages/licensing/schemas/signed-license.schema.json'),
    'utf8',
  ).trim();
  const rustLib = readFileSync(
    join(ROOT, 'crates/astrake-license-guard/src/lib.rs'),
    'utf8',
  ).trim();

  return `# @astrake/licensing — Complete Verified Contract (v${version})

## 1. Exported TypeScript Symbols (\`@astrake/licensing\`)
\`\`\`json
${JSON.stringify(exportsList, null, 2)}
\`\`\`

## 2. Canonical Integration Example (TypeScript / Bun)
\`\`\`ts
import {
  LicenseEngine,
  defineProductLicenseManifest,
} from '@astrake/licensing';
import rawManifest from './astrake.product.json';

export const MANIFEST = defineProductLicenseManifest(rawManifest as any);

export async function checkLicense(dataDir: string, storedLicense: string | null) {
  const engine = new LicenseEngine({ manifest: MANIFEST, dataDir });
  return engine.evaluate(storedLicense);
}
\`\`\`

## 3. Canonical Integration Example (Rust \`astrake-license-guard\`)
\`\`\`rust
use astrake_license_guard::{LicenseGuard, ProductLicenseConfig};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MyEntitlements {
    max_units: u32,
}

pub fn evaluate(raw_license: Option<&str>, pubkey_hex: &str) {
    let cfg = ProductLicenseConfig::from_hex(
        "myprod",
        "ASTRAKE-MYPROD-LICENSE-V1:",
        "MYPREQ1",
        "MYPLIC1",
        pubkey_hex,
    ).expect("valid config");
    let guard = LicenseGuard::new(cfg);
    let _eval = guard.evaluate::<MyEntitlements>(raw_license, None, 0, false);
}
\`\`\`

## 4. Rust Public Exports (\`crates/astrake-license-guard/src/lib.rs\`)
\`\`\`rust
${rustLib}
\`\`\`

## 5. JSON Schema — \`product-license.schema.json\`
\`\`\`json
${manifestSchema}
\`\`\`

## 6. JSON Schema — \`signed-license.schema.json\`
\`\`\`json
${signedSchema}
\`\`\`
`;
}

function syncOrCheck(filePath: string, expected: string): boolean {
  const normalized = `${expected.replace(/\r\n/g, '\n').trimEnd()}\n`;
  if (checkOnly) {
    if (!existsSync(filePath)) return false;
    return readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n') === normalized;
  }
  writeFileSync(filePath, normalized, 'utf8');
  return true;
}

const exportsList = extractExportNames();
const ok1 = syncOrCheck(join(ROOT, 'llms.txt'), buildLlmsTxt(exportsList));
const ok2 = syncOrCheck(join(ROOT, 'llms-full.txt'), buildLlmsFullTxt(exportsList));

if (checkOnly) {
  if (!ok1 || !ok2) {
    console.error('Drift detected in llms.txt or llms-full.txt. Run: bun run gen-llms');
    process.exit(1);
  }
  console.log('llms.txt and llms-full.txt match source contracts.');
} else {
  console.log('Generated llms.txt and llms-full.txt.');
}
