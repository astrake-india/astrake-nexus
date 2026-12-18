import { describe, expect, test } from 'bun:test';
import {
  generateEd25519KeyPair,
  issueSignedLicense,
} from '@astrake/licensing';
import { createStarterLicenseApp } from '../src/index';

describe('@astrake-nexus/starter', () => {
  test('request -> sign -> activate flow works end-to-end', async () => {
    const kp = generateEd25519KeyPair();
    const { app, manifest } = createStarterLicenseApp(kp.publicKeyHex);

    const reqRes = await app.fetch(new Request('http://localhost/api/license/request'));
    const { data: reqData } = (await reqRes.json()) as any;

    const issued = issueSignedLicense({
      manifest,
      request: reqData.request,
      licenseType: 'perpetual',
      customerName: 'Starter Customer',
      entitlements: { maxUnits: 50, tier: 'ENTERPRISE' },
      privateKey: kp.privateKey,
      publicKeyHex: kp.publicKeyHex,
    });

    const actRes = await app.fetch(
      new Request('http://localhost/api/license/activate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ license: issued.compactToken }),
      }),
    );
    expect(actRes.status).toBe(200);
    const { data: status } = (await actRes.json()) as any;
    expect(status.valid).toBe(true);
    expect(status.entitlements.maxUnits).toBe(50);
  });
});
