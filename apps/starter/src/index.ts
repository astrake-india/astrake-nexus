import { Hono } from 'hono';
import {
  LicenseEngine,
  MemoryAnchorStore,
  defineProductLicenseManifest,
} from '@astrake/licensing';
import rawManifest from '../astrake.product.json';

export interface StarterEntitlements extends Record<string, unknown> {
  maxUnits: number;
  tier: 'STANDARD' | 'ENTERPRISE';
}

export function createStarterLicenseApp(publicKeyHexOverride?: string) {
  const manifest = defineProductLicenseManifest({
    ...(rawManifest as any),
    ...(publicKeyHexOverride ? { publicKeyHex: publicKeyHexOverride } : {}),
  });

  const engine = new LicenseEngine<StarterEntitlements>({
    manifest,
    anchorStores: [new MemoryAnchorStore()],
    useOsAnchors: false,
  });

  let activeLicense: string | null = null;
  const app = new Hono();

  app.get('/api/license/status', async (c) => {
    const status = await engine.evaluate(activeLicense);
    return c.json({ data: status });
  });

  app.get('/api/license/request', (c) => {
    const req = engine.createLicenseRequest({
      stationId: 'starter-node-1',
      stationName: 'Starter Node',
      appVersion: '0.1.0',
    });
    return c.json({ data: req });
  });

  app.post('/api/license/activate', async (c) => {
    const body = (await c.req.json()) as { license?: string };
    const evalRes = await engine.evaluate(body.license, { isImportCheck: true });
    if (!evalRes.valid) {
      return c.json({ error: evalRes.reason, status: evalRes.status }, 402);
    }
    activeLicense = body.license || null;
    return c.json({ data: evalRes });
  });

  return { app, engine, manifest };
}
