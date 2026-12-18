import { resolve } from 'node:path';

const ROOT = resolve(import.meta.dir, '..');

async function run(cmd: string[], label: string) {
  console.log(`\n=== ${label} ===`);
  const proc = Bun.spawn(cmd, { cwd: ROOT, stdout: 'inherit', stderr: 'inherit' });
  const code = await proc.exited;
  if (code !== 0) {
    console.error(`FAILED: ${label} (exit ${code})`);
    process.exit(code);
  }
}

await run([process.execPath, 'run', './tools/emit-schemas.ts'], '1. Emit JSON Schemas');
await run([process.execPath, 'run', './tools/gen-llms.ts', '--check'], '2. Verify llms.txt & llms-full.txt');
await run([process.execPath, 'run', './tools/build.ts'], '3. Build all public packages');
await run([process.execPath, 'run', './tools/check.ts'], '4. Typecheck all TS workspaces');
await run([process.execPath, 'run', './tools/verify-vectors.ts'], '5. Verify TS golden vectors');
await run([process.execPath, 'test', '--jobs=1'], '6. Run Bun tests');
await run(['cargo', 'test', '--workspace'], '7. Run Rust cargo tests & golden vectors');
await run([process.execPath, 'run', './tools/audit-public-surface.ts'], '8. Audit public repo & npm tarballs');

console.log('\nALL VALIDATION GATES PASSED.');
