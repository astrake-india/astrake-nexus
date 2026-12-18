import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  FileAnchorStore,
  LicenseEngine,
  MemoryAnchorStore,
  canonicalizeJson,
  computeHardwareFingerprintFromRaw,
  decodeLicenseToken,
  decodeRequestToken,
  defineProductLicenseManifest,
  formatRustPublicKeyModule,
  generateEd25519KeyPair,
  inspectAnyToken,
  isPlaceholderHwId,
  issueSignedLicense,
  parseSmbiosType1Uuid,
  runLicenseDoctor,
  scaffoldLicensingFiles,
  validateEntitlementsForManifest,
} from '../src/index';

function makeManifest(publicKeyHex: string) {
  return defineProductLicenseManifest({
    productCode: 'sample',
    displayName: 'Sample Suite',
    domainPrefix: 'ASTRAKE-SAMPLE-LICENSE-V1:',
    requestPrefix: 'SMPREQ1',
    licensePrefix: 'SMPLIC1',
    fileExtension: '.smplic',
    clientCodePrefix: 'SMP',
    clientTypes: ['FACTORY', 'CAMPUS', 'COMMERCIAL'],
    publicKeyHex,
    maxTrialDays: 15,
    clockToleranceSecs: 3600,
    minAppVersion: '0.1.0',
    capacityUnitLabel: 'Max Units',
    capacityEntitlementKey: 'maxUnits',
    entitlementSchema: [
      { key: 'maxUnits', label: 'Max Units', type: 'integer', min: 1, max: 1000, required: true },
      {
        key: 'tier',
        label: 'Tier',
        type: 'enum',
        options: ['STANDARD', 'ENTERPRISE'],
        required: true,
      },
      {
        key: 'entitledModules',
        label: 'Modules',
        type: 'multi-select',
        options: ['CORE', 'ANALYTICS', 'AUDIT'],
        required: true,
      },
      { key: 'aiEnabled', label: 'AI Enabled', type: 'boolean', required: false, defaultValue: false },
    ],
  });
}

describe('@astrake/licensing', () => {
  test('canonicalizeJson sorts nested keys deterministically', () => {
    const a = { z: 1, a: { c: 3, b: [2, { y: 1, x: 0 }] } };
    const b = { a: { b: [2, { x: 0, y: 1 }], c: 3 }, z: 1 };
    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
    expect(canonicalizeJson(a)).toBe('{"a":{"b":[2,{"x":0,"y":1}],"c":3},"z":1}');
  });

  test('placeholder blacklist and SMBIOS Type 1 UUID mixed-endian parser', () => {
    expect(isPlaceholderHwId('00000000-0000-0000-0000-000000000000')).toBe(true);
    expect(isPlaceholderHwId('To Be Filled By O.E.M.')).toBe(true);
    expect(isPlaceholderHwId('12345678-1234-5678-90AB-CDEF01234567')).toBe(false);

    const buf = new Uint8Array(8 + 24 + 2);
    buf[1] = 2;
    buf[2] = 7;
    buf[8] = 1;
    buf[9] = 24;
    const rawUuid = [
      0x78, 0x56, 0x34, 0x12,
      0x34, 0x12,
      0x78, 0x56,
      0x90, 0xab,
      0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
    ];
    buf.set(rawUuid, 16);
    expect(parseSmbiosType1Uuid(buf)).toBe('12345678-1234-5678-90AB-CDEF01234567');
  });

  test('full request -> issue -> verify -> hardware mismatch -> clock rollback lifecycle', async () => {
    const kp = generateEd25519KeyPair();
    const manifest = makeManifest(kp.publicKeyHex);
    const fp = computeHardwareFingerprintFromRaw('os-machine-001', '12345678-1234-5678-90AB-CDEF01234567');
    let clockSec = Math.floor(Date.parse('2026-07-01T10:00:00.000Z') / 1000);
    const memStore = new MemoryAnchorStore();

    const engine = new LicenseEngine({
      manifest,
      anchorStores: [memStore],
      useOsAnchors: false,
      nowSec: () => clockSec,
      fingerprintOverride: fp,
    });

    const unactivated = await engine.evaluate(null);
    expect(unactivated.status).toBe('trial_unactivated');
    expect(unactivated.valid).toBe(false);
    expect(unactivated.daysRemaining).toBe(15);

    const { token: reqToken } = engine.createLicenseRequest({
      stationId: 'node-1',
      stationName: 'Plant Gate 1',
      appVersion: '0.1.0',
    });
    const decodedReq = decodeRequestToken(manifest, reqToken);
    expect(decodedReq.stationFingerprint).toBe(fp.stationFingerprint);

    const issued = issueSignedLicense({
      manifest,
      request: decodedReq,
      licenseType: 'subscription',
      customerName: 'Acme Operations',
      entitlements: {
        maxUnits: 32,
        tier: 'ENTERPRISE',
        entitledModules: ['CORE', 'AUDIT'],
      },
      privateKey: kp.privateKey,
      days: 365,
      now: new Date(clockSec * 1000),
    });

    const decodedLic = decodeLicenseToken(manifest, issued.compactToken);
    expect(decodedLic.payload.licenseId).toBe(issued.licenseId);
    expect(inspectAnyToken(issued.compactToken).productCode).toBe('sample');

    const active = await engine.evaluate(issued.compactToken);
    expect(active.valid).toBe(true);
    expect(active.status).toBe('active');
    expect(active.entitlements).toEqual({
      maxUnits: 32,
      tier: 'ENTERPRISE',
      entitledModules: ['CORE', 'AUDIT'],
      aiEnabled: false,
    });

    clockSec -= 7200;
    const tampered = await engine.evaluate(issued.compactToken);
    expect(tampered.valid).toBe(false);
    expect(tampered.status).toBe('clock_tampered');

    clockSec += 7200;
    const recovered = await engine.evaluate(issued.compactToken);
    expect(recovered.valid).toBe(true);

    const otherEngine = new LicenseEngine({
      manifest,
      anchorStores: [new MemoryAnchorStore()],
      useOsAnchors: false,
      nowSec: () => clockSec,
      fingerprintOverride: computeHardwareFingerprintFromRaw('different-os', null),
    });
    const mismatch = await otherEngine.evaluate(issued.compactToken);
    expect(mismatch.valid).toBe(false);
    expect(mismatch.status).toBe('hardware_mismatch');
  });

  test('validates dynamic entitlements against manifest', () => {
    const kp = generateEd25519KeyPair();
    const manifest = makeManifest(kp.publicKeyHex);
    expect(() =>
      validateEntitlementsForManifest(manifest, {
        maxUnits: 0,
        tier: 'ENTERPRISE',
        entitledModules: ['CORE'],
      }),
    ).toThrow();
    expect(() =>
      validateEntitlementsForManifest(manifest, {
        maxUnits: 8,
        tier: 'UNKNOWN_TIER',
        entitledModules: ['CORE'],
      }),
    ).toThrow();
  });

  test('scaffolding, rust pubkey export, anchor store, and doctor report', () => {
    const dir = mkdtempSync(join(tmpdir(), 'astrake-lic-test-'));
    try {
      const repoDir = join(dir, 'repo');
      const kp = generateEd25519KeyPair();

      const scaffold = scaffoldLicensingFiles({
        targetDir: repoDir,
        productCode: 'sampleapp',
        displayName: 'Sample Suite',
        withRust: true,
      });
      expect(existsSync(scaffold.manifestPath)).toBe(true);

      const manifestJson = JSON.parse(readFileSync(scaffold.manifestPath, 'utf8'));
      manifestJson.publicKeyHex = kp.publicKeyHex;
      writeFileSync(scaffold.manifestPath, JSON.stringify(manifestJson, null, 2));

      const rustPath = join(repoDir, 'src-rust', 'license_public_key.rs');
      writeFileSync(rustPath, formatRustPublicKeyModule('sampleapp', kp.publicKeyHex));

      const doc = runLicenseDoctor({ targetDir: repoDir });
      expect(doc.ok).toBe(true);

      const anchorPath = join(dir, '.anchor');
      const fStore = new FileAnchorStore(anchorPath);
      fStore.writeAnchor('{"ok":true}');
      expect(fStore.readAnchors()).toEqual(['{"ok":true}']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
