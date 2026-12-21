import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CallbackAnchorStore,
  FileAnchorStore,
  LicenseEngine,
  MemoryAnchorStore,
  canonicalizeJson,
  computeAnchorHmac,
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
  verifyAnchorState,
  type AnchorState,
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

  test('tampered/rotated anchors: locks unlicensed & trial, heals on valid paid license, migrates via legacyPublicKeysHex', async () => {
    const oldKp = generateEd25519KeyPair();
    const newKp = generateEd25519KeyPair();
    const manifest = makeManifest(newKp.publicKeyHex);
    const fp = computeHardwareFingerprintFromRaw('os-machine-rot', 'ABCDEF12-3456-7890-ABCD-EF1234567890');
    const nowSec = Math.floor(Date.parse('2026-12-20T12:00:00.000Z') / 1000);
    const firstSeenUtc = nowSec - 10 * 86_400;
    const highWaterUtc = nowSec - 60;
    const oldTrialIds = ['SMP-TRIAL-001'];

    const oldAnchor: AnchorState = {
      firstSeenUtc,
      highWaterUtc,
      trialBurned: false,
      consumedTrialIds: oldTrialIds,
      hmac: computeAnchorHmac(
        fp.stationFingerprint,
        oldKp.publicKeyHex,
        firstSeenUtc,
        highWaterUtc,
        false,
        oldTrialIds,
      ),
    };
    const oldAnchorJson = JSON.stringify(oldAnchor);

    // Prepare valid request & licenses signed under newKp
    const baseEngine = new LicenseEngine({
      manifest,
      anchorStores: [new MemoryAnchorStore()],
      useOsAnchors: false,
      nowSec: () => nowSec,
      fingerprintOverride: fp,
    });
    const { request } = baseEngine.createLicenseRequest({
      stationId: 'rot-1',
      stationName: 'Rotation Test',
      appVersion: '0.2.1',
    });

    const trialLic = issueSignedLicense({
      manifest,
      request,
      licenseType: 'trial',
      customerName: 'Acme Trial',
      entitlements: { maxUnits: 4, tier: 'STANDARD', entitledModules: ['CORE'] },
      privateKey: newKp.privateKey,
      days: 10,
      now: new Date(nowSec * 1000),
    });

    const subLic = issueSignedLicense({
      manifest,
      request,
      licenseType: 'subscription',
      customerName: 'Acme Paid',
      entitlements: { maxUnits: 16, tier: 'ENTERPRISE', entitledModules: ['CORE', 'AUDIT'] },
      privateKey: newKp.privateKey,
      days: 30,
      now: new Date(nowSec * 1000),
    });

    const perpLic = issueSignedLicense({
      manifest,
      request,
      licenseType: 'perpetual',
      customerName: 'Acme Perpetual',
      entitlements: { maxUnits: 64, tier: 'ENTERPRISE', entitledModules: ['CORE', 'AUDIT'] },
      privateKey: newKp.privateKey,
      now: new Date(nowSec * 1000),
    });

    const forgedSubLic = issueSignedLicense({
      manifest: makeManifest(oldKp.publicKeyHex),
      request,
      licenseType: 'subscription',
      customerName: 'Forged Co',
      entitlements: { maxUnits: 16, tier: 'ENTERPRISE', entitledModules: ['CORE'] },
      privateKey: oldKp.privateKey,
      days: 30,
      now: new Date(nowSec * 1000),
    });

    const otherFp = computeHardwareFingerprintFromRaw('different-hw', null);
    const wrongHwSubLic = issueSignedLicense({
      manifest,
      request: {
        ...request,
        osIdHash: otherFp.osIdHash,
        boardHash: otherFp.boardHash,
        stationFingerprint: otherFp.stationFingerprint,
      },
      licenseType: 'subscription',
      customerName: 'Wrong HW',
      entitlements: { maxUnits: 16, tier: 'ENTERPRISE', entitledModules: ['CORE'] },
      privateKey: newKp.privateKey,
      days: 30,
      now: new Date(nowSec * 1000),
    });

    // 1. Old-key or corrupted anchor + no license -> tampered
    const store1 = new MemoryAnchorStore(oldAnchorJson);
    const engine1 = new LicenseEngine({
      manifest,
      anchorStores: [store1],
      useOsAnchors: false,
      nowSec: () => nowSec,
      fingerprintOverride: fp,
    });
    const noLicRes = await engine1.evaluate(null);
    expect(noLicRes.valid).toBe(false);
    expect(noLicRes.status).toBe('tampered');
    expect(noLicRes.trialBurned).toBe(true);
    expect(store1.current).toBe(oldAnchorJson);

    const corruptStore = new MemoryAnchorStore('{not-json');
    const corruptEngine = new LicenseEngine({
      manifest,
      anchorStores: [corruptStore],
      useOsAnchors: false,
      nowSec: () => nowSec,
      fingerprintOverride: fp,
    });
    expect((await corruptEngine.evaluate(null)).status).toBe('tampered');

    // 2. Old-key/corrupted anchor + valid signed trial -> STILL tampered
    const trialOnTampered = await engine1.evaluate(trialLic.compactToken, { isImportCheck: true });
    expect(trialOnTampered.valid).toBe(false);
    expect(trialOnTampered.status).toBe('tampered');
    expect(trialOnTampered.trialBurned).toBe(true);
    expect(store1.current).toBe(oldAnchorJson);

    // 3. Old-key anchor + forged OR wrong-hardware subscription -> rejected, anchor untouched
    const forgedRes = await engine1.evaluate(forgedSubLic.compactToken, { isImportCheck: true });
    expect(forgedRes.valid).toBe(false);
    expect(forgedRes.status).toBe('invalid');
    expect(forgedRes.trialBurned).toBe(true);
    expect(store1.current).toBe(oldAnchorJson);

    const wrongHwRes = await engine1.evaluate(wrongHwSubLic.compactToken, { isImportCheck: true });
    expect(wrongHwRes.valid).toBe(false);
    expect(wrongHwRes.status).toBe('hardware_mismatch');
    expect(wrongHwRes.trialBurned).toBe(true);
    expect(store1.current).toBe(oldAnchorJson);

    // 4a. Old-key anchor + valid signed subscription -> heals anchor with trialBurned=true
    const healedSub = await engine1.evaluate(subLic.compactToken, { isImportCheck: true });
    expect(healedSub.valid).toBe(true);
    expect(healedSub.status).toBe('active');
    expect(healedSub.trialBurned).toBe(true);
    const rewrittenSubAnchor = JSON.parse(store1.current!) as AnchorState;
    expect(verifyAnchorState(rewrittenSubAnchor, fp.stationFingerprint, newKp.publicKeyHex)).toBe(true);
    expect(rewrittenSubAnchor.trialBurned).toBe(true);

    // Subsequent evaluation stays active
    const afterHeal = await engine1.evaluate(subLic.compactToken);
    expect(afterHeal.valid).toBe(true);
    expect(afterHeal.status).toBe('active');

    // Removing paid license after recovery returns expired (trial burned), NOT trial_unactivated
    const afterRemoval = await engine1.evaluate(null);
    expect(afterRemoval.valid).toBe(false);
    expect(afterRemoval.status).toBe('expired');
    expect(afterRemoval.trialBurned).toBe(true);

    // 4b. Corrupted anchor + valid signed perpetual -> heals cleanly with trialBurned=true
    const perpStore = new MemoryAnchorStore('{corrupt-json');
    const perpEngine = new LicenseEngine({
      manifest,
      anchorStores: [perpStore],
      useOsAnchors: false,
      nowSec: () => nowSec,
      fingerprintOverride: fp,
    });
    const healedPerp = await perpEngine.evaluate(perpLic.compactToken, { isImportCheck: true });
    expect(healedPerp.valid).toBe(true);
    expect(healedPerp.status).toBe('active');
    expect(healedPerp.trialBurned).toBe(true);
    const rewrittenPerpAnchor = JSON.parse(perpStore.current!) as AnchorState;
    expect(verifyAnchorState(rewrittenPerpAnchor, fp.stationFingerprint, newKp.publicKeyHex)).toBe(true);
    expect(rewrittenPerpAnchor.trialBurned).toBe(true);

    // 5. legacyPublicKeysHex migrates anchor seamlessly preserving state & re-signing under active key
    const migrationManifest = defineProductLicenseManifest({
      ...manifest,
      publicKeyHex: newKp.publicKeyHex,
      legacyPublicKeysHex: [oldKp.publicKeyHex.toUpperCase()],
    });
    expect(migrationManifest.legacyPublicKeysHex).toEqual([oldKp.publicKeyHex.toLowerCase()]);

    const migrateStore = new MemoryAnchorStore(oldAnchorJson);
    const migrateEngine = new LicenseEngine({
      manifest: migrationManifest,
      anchorStores: [migrateStore],
      useOsAnchors: false,
      nowSec: () => nowSec,
      fingerprintOverride: fp,
    });
    const migratedRes = await migrateEngine.evaluate(null);
    expect(migratedRes.status).toBe('trial_unactivated');
    expect(migratedRes.daysRemaining).toBe(5);
    const migratedAnchor = JSON.parse(migrateStore.current!) as AnchorState;
    expect(verifyAnchorState(migratedAnchor, fp.stationFingerprint, newKp.publicKeyHex)).toBe(true);
    expect(migratedAnchor.firstSeenUtc).toBe(firstSeenUtc);
    expect(migratedAnchor.highWaterUtc).toBe(nowSec);
    expect(migratedAnchor.trialBurned).toBe(false);
    expect(migratedAnchor.consumedTrialIds).toEqual(oldTrialIds);
  });

  test('subscriptionGraceDays, postGraceMode (read_only vs block), CallbackAnchorStore, and security invariants', async () => {
    const kp = generateEd25519KeyPair();
    const fp = computeHardwareFingerprintFromRaw('os-grace-001', 'ABCDEF01-1111-2222-3333-444455556666');
    const baseNowSec = Math.floor(Date.parse('2026-06-01T12:00:00.000Z') / 1000);
    let clockSec = baseNowSec;

    const graceReadOnlyManifest = defineProductLicenseManifest({
      ...makeManifest(kp.publicKeyHex),
      subscriptionGraceDays: 30,
      postGraceMode: 'read_only',
    });

    // SQL-like async CallbackAnchorStore
    let dbRow: string | null = null;
    const cbStore = new CallbackAnchorStore({
      read: async () => dbRow,
      write: async (jsonStr) => {
        dbRow = jsonStr;
      },
    });

    const engine = new LicenseEngine({
      manifest: graceReadOnlyManifest,
      anchorStores: [cbStore],
      useOsAnchors: false,
      nowSec: () => clockSec,
      fingerprintOverride: fp,
    });

    const { request } = engine.createLicenseRequest({
      stationId: 'srv-01',
      stationName: 'Clinical Node',
      appVersion: '0.3.0',
    });

    const issued = issueSignedLicense({
      manifest: graceReadOnlyManifest,
      request,
      licenseType: 'subscription',
      customerName: 'Clinic One',
      entitlements: {
        maxUnits: 25,
        tier: 'ENTERPRISE',
        entitledModules: ['CORE', 'AUDIT'],
      },
      privateKey: kp.privateKey,
      days: 30,
      now: new Date(baseNowSec * 1000),
    });

    const expUtc = Math.floor(Date.parse(issued.expiresAt!) / 1000);
    const expectedGraceEndsAt = new Date((expUtc + 30 * 86_400) * 1000).toISOString();

    // 1. Active before expiry
    const activeRes = await engine.evaluate(issued.compactToken);
    expect(activeRes.valid).toBe(true);
    expect(activeRes.status).toBe('active');
    expect(activeRes.readOnly).toBe(false);
    expect(activeRes.graceEndsAt).toBe(expectedGraceEndsAt);
    expect(activeRes.graceDaysRemaining).toBe(30);
    expect(dbRow).not.toBeNull();

    // 2. Inside 30-day grace window (10 days past expiry -> 20 days remaining)
    clockSec = expUtc + 10 * 86_400;
    const graceRes = await engine.evaluate(issued.compactToken);
    expect(graceRes.valid).toBe(true);
    expect(graceRes.status).toBe('grace_period');
    expect(graceRes.readOnly).toBe(false);
    expect(graceRes.graceEndsAt).toBe(expectedGraceEndsAt);
    expect(graceRes.graceDaysRemaining).toBe(20);
    expect(graceRes.entitlements).toEqual({
      maxUnits: 25,
      tier: 'ENTERPRISE',
      entitledModules: ['CORE', 'AUDIT'],
      aiEnabled: false,
    });

    // 3. Past grace window with postGraceMode='read_only' -> expired_read_only preserving entitlements
    clockSec = expUtc + 31 * 86_400;
    const roRes = await engine.evaluate(issued.compactToken);
    expect(roRes.valid).toBe(false);
    expect(roRes.status).toBe('expired_read_only');
    expect(roRes.readOnly).toBe(true);
    expect(roRes.graceEndsAt).toBe(expectedGraceEndsAt);
    expect(roRes.graceDaysRemaining).toBe(0);
    expect(roRes.entitlements).toEqual({
      maxUnits: 25,
      tier: 'ENTERPRISE',
      entitledModules: ['CORE', 'AUDIT'],
      aiEnabled: false,
    });

    // 4. Rolling clock back into grace window MUST fail with clock_tampered (never grant grace or read_only)
    clockSec = expUtc + 5 * 86_400;
    const rolledRes = await engine.evaluate(issued.compactToken);
    expect(rolledRes.valid).toBe(false);
    expect(rolledRes.status).toBe('clock_tampered');
    expect(rolledRes.readOnly).toBe(false);
    expect(rolledRes.entitlements).toBeNull();

    // 5. Corrupting anchor past grace window MUST return tampered (never grant expired_read_only)
    const corruptStore = new MemoryAnchorStore('{corrupt');
    const corruptRoEngine = new LicenseEngine({
      manifest: graceReadOnlyManifest,
      anchorStores: [corruptStore],
      useOsAnchors: false,
      nowSec: () => expUtc + 31 * 86_400,
      fingerprintOverride: fp,
    });
    const corruptRoRes = await corruptRoEngine.evaluate(issued.compactToken);
    expect(corruptRoRes.valid).toBe(false);
    expect(corruptRoRes.status).toBe('tampered');
    expect(corruptRoRes.readOnly).toBe(false);
    expect(corruptRoRes.entitlements).toBeNull();
    expect(corruptStore.current).toBe('{corrupt');

    // 6. Corrupting anchor INSIDE grace window heals anchor with trialBurned=true
    const corruptGraceStore = new MemoryAnchorStore('{corrupt');
    const corruptGraceEngine = new LicenseEngine({
      manifest: graceReadOnlyManifest,
      anchorStores: [corruptGraceStore],
      useOsAnchors: false,
      nowSec: () => expUtc + 10 * 86_400,
      fingerprintOverride: fp,
    });
    const healedGraceRes = await corruptGraceEngine.evaluate(issued.compactToken);
    expect(healedGraceRes.valid).toBe(true);
    expect(healedGraceRes.status).toBe('grace_period');
    expect(healedGraceRes.trialBurned).toBe(true);
    const healedAnchor = JSON.parse(corruptGraceStore.current!) as AnchorState;
    expect(verifyAnchorState(healedAnchor, fp.stationFingerprint, kp.publicKeyHex)).toBe(true);
    expect(healedAnchor.trialBurned).toBe(true);

    // 7. Default manifest (subscriptionGraceDays=0, postGraceMode='block') strictly blocks on expiry
    const defaultManifest = makeManifest(kp.publicKeyHex);
    expect(defaultManifest.subscriptionGraceDays).toBe(0);
    expect(defaultManifest.postGraceMode).toBe('block');
    const strictEngine = new LicenseEngine({
      manifest: defaultManifest,
      anchorStores: [new MemoryAnchorStore()],
      useOsAnchors: false,
      nowSec: () => expUtc + 1,
      fingerprintOverride: fp,
    });
    const strictRes = await strictEngine.evaluate(issued.compactToken);
    expect(strictRes.valid).toBe(false);
    expect(strictRes.status).toBe('expired');
    expect(strictRes.readOnly).toBe(false);
    expect(strictRes.graceEndsAt).toBeNull();
    expect(strictRes.entitlements).toBeNull();

    // 8. CallbackAnchorStore error resilience & array return
    const resilientStore = new CallbackAnchorStore({
      read: () => {
        throw new Error('db offline');
      },
      write: () => {
        throw new Error('db readonly');
      },
    });
    expect(await resilientStore.readAnchors()).toEqual([]);
    await resilientStore.writeAnchor('{}', {
      firstSeenUtc: 0,
      highWaterUtc: 0,
      trialBurned: false,
      consumedTrialIds: [],
      hmac: '',
    });
  });
});
