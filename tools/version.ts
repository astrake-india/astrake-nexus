import { readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dir, '..');
const version = (await readFile(join(ROOT, 'VERSION'), 'utf8')).trim();
if (!/^\d+\.\d+\.\d+(-[\w.-]+)?$/.test(version)) {
  throw new Error(`Invalid VERSION: ${version}`);
}

const packageFiles = [
  'package.json',
  'packages/licensing/package.json',
  'packages/mcp/package.json',
  'apps/starter/package.json',
];

for (const rel of packageFiles) {
  const full = join(ROOT, rel);
  const json = JSON.parse(await readFile(full, 'utf8')) as Record<string, unknown>;
  json.version = version;
  await writeFile(full, `${JSON.stringify(json, null, 2)}\n`, 'utf8');
  console.log(`  ✓ ${rel} -> ${version}`);
}

const cargoTomlPath = join(ROOT, 'Cargo.toml');
let cargoToml = await readFile(cargoTomlPath, 'utf8');
cargoToml = cargoToml.replace(/^version\s*=\s*"[^"]+"/m, `version = "${version}"`);
await writeFile(cargoTomlPath, cargoToml, 'utf8');

const crateCargoPath = join(ROOT, 'crates', 'astrake-license-guard', 'Cargo.toml');
let crateCargo = await readFile(crateCargoPath, 'utf8');
crateCargo = crateCargo.replace(/^version\s*=\s*"[^"]+"/m, `version = "${version}"`);
await writeFile(crateCargoPath, crateCargo, 'utf8');
console.log(`  ✓ Cargo manifests -> ${version}`);

const mcpIndexPath = join(ROOT, 'packages', 'mcp', 'src', 'index.ts');
let mcpIndex = await readFile(mcpIndexPath, 'utf8');
mcpIndex = mcpIndex.replace(/export const NEXUS_MCP_VERSION = '[^']+';/, `export const NEXUS_MCP_VERSION = '${version}';`);
await writeFile(mcpIndexPath, mcpIndex, 'utf8');
console.log(`  ✓ NEXUS_MCP_VERSION -> ${version}`);
