#!/usr/bin/env bun
import { startNexusMcpStdio } from './index';

startNexusMcpStdio().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
