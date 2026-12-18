import { resolve } from 'node:path';

const ROOT = resolve(import.meta.dir, '..');
const checks: Array<{ cwd: string; script: string }> = [
  { cwd: 'packages/licensing', script: 'typecheck' },
  { cwd: 'packages/licensing', script: 'check' },
  { cwd: 'packages/mcp', script: 'check' },
  { cwd: 'apps/starter', script: 'typecheck' },
];

for (const item of checks) {
  console.log(`[check] ${item.cwd} -> bun run ${item.script}`);
  const proc = Bun.spawn([process.execPath, 'run', item.script], {
    cwd: resolve(ROOT, item.cwd),
    stdout: 'inherit',
    stderr: 'inherit',
  });
  const code = await proc.exited;
  if (code !== 0) process.exit(code);
}
console.log(`Checked ${checks.length} TypeScript projects cleanly.`);
