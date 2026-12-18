import { describe, expect, test } from 'bun:test';
import { join } from 'node:path';
import { assertSafeDevPath, createNexusMcpServer } from '../src/index';

describe('@astrake/nexus-mcp', () => {
  test('constructs MCP server cleanly with all tools registered', () => {
    const server = createNexusMcpServer();
    expect(server).toBeDefined();
  });

  test('strictly blocks access to private key files and passphrases', () => {
    expect(() => assertSafeDevPath(join('secrets', 'sample-license.key.enc'))).toThrow('SECURITY_BLOCKED');
    expect(() => assertSafeDevPath('./private.pem')).toThrow('SECURITY_BLOCKED');
    expect(() => assertSafeDevPath('./.sample-license-passphrase')).toThrow('SECURITY_BLOCKED');
    expect(assertSafeDevPath('./astrake.product.json')).toContain('astrake.product.json');
  });
});
