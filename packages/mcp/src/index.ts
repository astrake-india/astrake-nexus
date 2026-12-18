import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  LicenseEngine,
  MemoryAnchorStore,
  ProductLicenseManifestSchema,
  defineProductLicenseManifest,
  generateEd25519KeyPair,
  inspectAnyToken,
  issueSignedLicense,
  runLicenseDoctor,
  scaffoldLicensingFiles,
} from '@astrake/licensing';
import { z } from 'zod';

export const NEXUS_MCP_VERSION = '0.2.0';

export function assertSafeDevPath(rawPath: string): string {
  const norm = rawPath.replace(/\\/g, '/').toLowerCase();
  if (
    norm.endsWith('.key.enc') ||
    norm.endsWith('.pem') ||
    norm.endsWith('.p12') ||
    norm.endsWith('.pfx') ||
    norm.includes('-license-passphrase')
  ) {
    throw new Error(
      'SECURITY_BLOCKED: @astrake/nexus-mcp strictly refuses access to private signing keys or passphrases.',
    );
  }
  return resolve(rawPath);
}

function resolveDocsText(kind: 'summary' | 'full'): string {
  const file = kind === 'summary' ? 'llms.txt' : 'llms-full.txt';
  const candidates = [
    resolve(import.meta.dir, '../../', file),
    resolve(import.meta.dir, '../../../', file),
    join(process.cwd(), 'node_modules/@astrake/licensing', file),
  ];
  for (const p of candidates) {
    if (existsSync(p)) return readFileSync(p, 'utf8');
  }
  return `Documentation file ${file} not found in local bundle.`;
}

export function createNexusMcpServer(): McpServer {
  const server = new McpServer({
    name: 'astrake-nexus-mcp',
    version: NEXUS_MCP_VERSION,
  });

  server.tool(
    'get_contract_docs',
    'Read verified @astrake/licensing and astrake-license-guard API contracts (llms.txt or llms-full.txt).',
    { detail: z.enum(['summary', 'full']).default('summary') },
    async ({ detail }) => ({
      content: [{ type: 'text', text: resolveDocsText(detail) }],
    }),
  );

  server.tool(
    'validate_product_manifest',
    'Validate an astrake.product.json manifest object or JSON string against ProductLicenseManifestSchema.',
    { manifestJson: z.string() },
    async ({ manifestJson }) => {
      const parsed = JSON.parse(manifestJson) as unknown;
      const res = ProductLicenseManifestSchema.safeParse(parsed);
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              res.success
                ? { ok: true, manifest: defineProductLicenseManifest(res.data) }
                : { ok: false, issues: res.error.issues },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  server.tool(
    'scaffold_licensing_files',
    'Scaffold astrake.product.json, TS wrapper, and optional Rust public key stub into a product directory.',
    {
      targetDir: z.string(),
      productCode: z.string(),
      displayName: z.string().optional(),
      withRust: z.boolean().default(false),
    },
    async ({ targetDir, productCode, displayName, withRust }) => {
      const safeDir = assertSafeDevPath(targetDir);
      const result = scaffoldLicensingFiles({
        targetDir: safeDir,
        productCode,
        displayName,
        withRust,
      });
      return {
        content: [{ type: 'text', text: JSON.stringify({ ok: true, ...result }, null, 2) }],
      };
    },
  );

  server.tool(
    'run_license_doctor',
    'Audit a product repository for manifest validity, Rust/TS key sync, crypto self-test, and secret leaks.',
    {
      targetDir: z.string(),
      manifestPath: z.string().optional(),
    },
    async ({ targetDir, manifestPath }) => {
      const safeDir = assertSafeDevPath(targetDir);
      const safeManifest = manifestPath ? assertSafeDevPath(manifestPath) : undefined;
      const report = runLicenseDoctor({ targetDir: safeDir, manifestPath: safeManifest });
      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      };
    },
  );

  server.tool(
    'generate_dev_test_vectors',
    'Generate ephemeral in-memory dev keypair + valid request & signed license tokens for local tests/CI (never touches production keys).',
    {
      manifestJson: z.string(),
      entitlementsJson: z.string().default('{}'),
      licenseType: z.enum(['trial', 'subscription', 'perpetual']).default('subscription'),
      days: z.number().int().min(1).max(3650).default(30),
    },
    async ({ manifestJson, entitlementsJson, licenseType, days }) => {
      const baseManifest = defineProductLicenseManifest(JSON.parse(manifestJson) as never);
      const kp = generateEd25519KeyPair();
      const ephemeralManifest = { ...baseManifest, publicKeyHex: kp.publicKeyHex };
      const engine = new LicenseEngine({
        manifest: ephemeralManifest,
        anchorStores: [new MemoryAnchorStore()],
        useOsAnchors: false,
      });
      const req = engine.createLicenseRequest({
        stationId: 'mcp-dev-node',
        stationName: `${ephemeralManifest.displayName} Dev Node`,
        appVersion: ephemeralManifest.minAppVersion,
      });
      const issued = issueSignedLicense({
        manifest: ephemeralManifest,
        request: req.request,
        licenseType,
        customerName: 'Astrake Dev Test',
        entitlements: JSON.parse(entitlementsJson) as Record<string, unknown>,
        privateKey: kp.privateKey,
        publicKeyHex: kp.publicKeyHex,
        days: licenseType === 'perpetual' ? undefined : days,
      });
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                ok: true,
                ephemeralPublicKeyHex: kp.publicKeyHex,
                requestToken: req.token,
                licenseToken: issued.compactToken,
                signedFile: issued.signedFile,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  server.tool(
    'decode_token',
    'Inspect any public request or license token string (does not verify or read private keys).',
    { token: z.string() },
    async ({ token }) => {
      const inspected = inspectAnyToken(token);
      return {
        content: [{ type: 'text', text: JSON.stringify({ ok: true, ...inspected }, null, 2) }],
      };
    },
  );

  return server;
}

export async function startNexusMcpStdio(): Promise<void> {
  const server = createNexusMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
