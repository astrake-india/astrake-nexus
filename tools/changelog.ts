import { readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dir, '..');
const version = (await readFile(join(ROOT, 'VERSION'), 'utf8')).trim();
const changelogPath = join(ROOT, 'CHANGELOG.md');
const existing = await readFile(changelogPath, 'utf8').catch(() => '# Changelog\n\n');

if (!existing.includes(`## [${version}]`)) {
  const today = new Date().toISOString().slice(0, 10);
  const section = `## [${version}] - ${today}\n\n- Initial release of \`@astrake/licensing\`, \`@astrake/nexus-mcp\`, \`astrake-license-guard\`, and standalone multi-product Nexus Control Plane.\n\n`;
  await writeFile(changelogPath, `${existing.trimEnd()}\n\n${section}`, 'utf8');
  console.log(`Added CHANGELOG entry for v${version}`);
} else {
  console.log(`CHANGELOG already contains v${version}`);
}
