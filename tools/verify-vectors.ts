import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  MemoryAnchorStore,
  LicenseEngine,
  canonicalizeJson,
  computeAnchorHmac,
  computeHardwareFingerprintFromRaw,
  defineProductLicenseManifest,
  generateEd25519KeyPair,
  issueSignedLicense,
  verifyCanonicalPayload,
  type LicenseRequest,
} from '../packages/licensing/src/index';

const ROOT = resolve(import.meta.dir, '..');
const VECTORS_PATH = join(ROOT, 'fixtures', 'golden-vectors', 'vectors.json');

interface GoldenVectors {
  version: number;
  canonicalSample: {
    input: unknown;
    expectedCanonical: string;
  };
  hardwareFingerprint: {
    osId: string;
    boardId: string;
    expectedOsIdHash: string;
    expectedBoardHash: string;
    expectedStationFingerprint: string;
  };
  anchorHmac: {
    stationFingerprint: string;
    publicKeyHex: string;
    firstSeenUtc: number;
    highWaterUtc: number;
    trialBurned: boolean;
    consumedTrialIds: string[];
    expectedHmac: string;
  };
  signedLicense: {
    productCode: string;
    domainPrefix: string;
    requestPrefix: string;
    licensePrefix: string;
    publicKeyHex: string;
    nowUtc: number;
    compactToken: string;
    signedFile: Record<string, unknown>;
  };
  subscriptionGraceCases: Array<{
    name: string;
    subscriptionGraceDays: number;
    postGraceMode: 'block' | 'read_only';
    nowUtc: number;
    priorHighWaterUtc: number | null;
    expectedValid: boolean;
    expectedStatus: string;
    expectedReadOnly: boolean;
    expectedGraceEndsAt: string | null;
    expectedGraceDaysRemaining: number;
    expectedHasEntitlements: boolean;
    expectedClockTampered: boolean;
  }>;
}

function generateVectors(): GoldenVectors {
  const canonicalInput = {
    z: 'last',
    a: 1,
    nested: { d: [3, { b: true, a: null }], c: 'ok' },
  };
  const expectedCanonical = canonicalizeJson(canonicalInput);
  const fp = computeHardwareFingerprintFromRaw('win-machine-guid-1234', 'ABCDEF01-2345-6789-ABCD-EF0123456789');

  const kp = generateEd25519KeyPair();
  const manifest = defineProductLicenseManifest({
    productCode: 'sample',
    displayName: 'Astrake Sample',
    domainPrefix: 'ASTRAKE-SAMPLE-LICENSE-V1:',
    requestPrefix: 'SMPREQ1',
    licensePrefix: 'SMPLIC1',
    fileExtension: '.smplic',
    clientCodePrefix: 'SMP',
    clientTypes: ['COMMERCIAL'],
    publicKeyHex: kp.publicKeyHex,
    maxTrialDays: 15,
    clockToleranceSecs: 3600,
    minAppVersion: '0.1.0',
    entitlementSchema: [
      { key: 'maxUnits', label: 'Max Units', type: 'integer', min: 1, max: 500, required: true },
      { key: 'tier', label: 'Tier', type: 'enum', options: ['STANDARD', 'PRO'], required: true },
    ],
  });

  const fixedNow = new Date('2026-06-01T12:00:00.000Z');
  const nowUtc = Math.floor(fixedNow.getTime() / 1000);
  const request: LicenseRequest = {
    formatVersion: 1,
    productCode: 'sample',
    stationId: 'station-golden-01',
    stationName: 'Golden Node',
    os: 'linux',
    arch: 'x64',
    osIdHash: fp.osIdHash,
    boardHash: fp.boardHash,
    stationFingerprint: fp.stationFingerprint,
    appVersion: '0.1.0',
    createdAt: fixedNow.toISOString(),
  };

  const issued = issueSignedLicense({
    manifest,
    request,
    licenseType: 'subscription',
    customerName: 'Golden Corp',
    entitlements: { maxUnits: 42, tier: 'PRO' },
    privateKey: kp.privateKey,
    publicKeyHex: kp.publicKeyHex,
    days: 365,
    licenseId: 'SMP-20260601-GOLDEN01',
    now: fixedNow,
  });

  const consumedTrialIds = ['SMP-TRIAL-2', 'SMP-TRIAL-1'];
  const expectedHmac = computeAnchorHmac(
    fp.stationFingerprint,
    kp.publicKeyHex,
    nowUtc - 86400,
    nowUtc,
    false,
    consumedTrialIds,
  );

  const expUtc = Math.floor(Date.parse(issued.expiresAt!) / 1000);
  const graceEnds30dIso = new Date((expUtc + 30 * 86_400) * 1000).toISOString();

  return {
    version: 1,
    canonicalSample: {
      input: canonicalInput,
      expectedCanonical,
    },
    hardwareFingerprint: {
      osId: 'win-machine-guid-1234',
      boardId: 'ABCDEF01-2345-6789-ABCD-EF0123456789',
      expectedOsIdHash: fp.osIdHash,
      expectedBoardHash: fp.boardHash ?? '',
      expectedStationFingerprint: fp.stationFingerprint,
    },
    anchorHmac: {
      stationFingerprint: fp.stationFingerprint,
      publicKeyHex: kp.publicKeyHex,
      firstSeenUtc: nowUtc - 86400,
      highWaterUtc: nowUtc,
      trialBurned: false,
      consumedTrialIds,
      expectedHmac,
    },
    signedLicense: {
      productCode: manifest.productCode,
      domainPrefix: manifest.domainPrefix,
      requestPrefix: manifest.requestPrefix,
      licensePrefix: manifest.licensePrefix,
      publicKeyHex: kp.publicKeyHex,
      nowUtc,
      compactToken: issued.compactToken,
      signedFile: issued.signedFile as unknown as Record<string, unknown>,
    },
    subscriptionGraceCases: [
      {
        name: 'subscription_in_grace_30d',
        subscriptionGraceDays: 30,
        postGraceMode: 'read_only',
        nowUtc: expUtc + 10 * 86_400,
        priorHighWaterUtc: null,
        expectedValid: true,
        expectedStatus: 'grace_period',
        expectedReadOnly: false,
        expectedGraceEndsAt: graceEnds30dIso,
        expectedGraceDaysRemaining: 20,
        expectedHasEntitlements: true,
        expectedClockTampered: false,
      },
      {
        name: 'subscription_post_grace_read_only',
        subscriptionGraceDays: 30,
        postGraceMode: 'read_only',
        nowUtc: expUtc + 31 * 86_400,
        priorHighWaterUtc: null,
        expectedValid: false,
        expectedStatus: 'expired_read_only',
        expectedReadOnly: true,
        expectedGraceEndsAt: graceEnds30dIso,
        expectedGraceDaysRemaining: 0,
        expectedHasEntitlements: true,
        expectedClockTampered: false,
      },
      {
        name: 'subscription_post_grace_block_default',
        subscriptionGraceDays: 0,
        postGraceMode: 'block',
        nowUtc: expUtc + 60,
        priorHighWaterUtc: null,
        expectedValid: false,
        expectedStatus: 'expired',
        expectedReadOnly: false,
        expectedGraceEndsAt: null,
        expectedGraceDaysRemaining: 0,
        expectedHasEntitlements: false,
        expectedClockTampered: false,
      },
      {
        name: 'subscription_grace_denied_on_clock_tamper',
        subscriptionGraceDays: 30,
        postGraceMode: 'read_only',
        nowUtc: expUtc + 10 * 86_400,
        priorHighWaterUtc: expUtc + 20 * 86_400,
        expectedValid: false,
        expectedStatus: 'clock_tampered',
        expectedReadOnly: false,
        expectedGraceEndsAt: null,
        expectedGraceDaysRemaining: 0,
        expectedHasEntitlements: false,
        expectedClockTampered: true,
      },
    ],
  };
}

async function verifyVectors(): Promise<void> {
  const raw = JSON.parse(readFileSync(VECTORS_PATH, 'utf8')) as GoldenVectors;
  const actualCanonical = canonicalizeJson(raw.canonicalSample.input);
  if (actualCanonical !== raw.canonicalSample.expectedCanonical) {
    throw new Error(`Canonical mismatch: ${actualCanonical} !== ${raw.canonicalSample.expectedCanonical}`);
  }

  const fp = computeHardwareFingerprintFromRaw(
    raw.hardwareFingerprint.osId,
    raw.hardwareFingerprint.boardId,
  );
  if (
    fp.osIdHash !== raw.hardwareFingerprint.expectedOsIdHash ||
    fp.boardHash !== raw.hardwareFingerprint.expectedBoardHash ||
    fp.stationFingerprint !== raw.hardwareFingerprint.expectedStationFingerprint
  ) {
    throw new Error('Hardware fingerprint vector mismatch');
  }

  const hmac = computeAnchorHmac(
    raw.anchorHmac.stationFingerprint,
    raw.anchorHmac.publicKeyHex,
    raw.anchorHmac.firstSeenUtc,
    raw.anchorHmac.highWaterUtc,
    raw.anchorHmac.trialBurned,
    raw.anchorHmac.consumedTrialIds,
  );
  if (hmac !== raw.anchorHmac.expectedHmac) {
    throw new Error(`Anchor HMAC mismatch: ${hmac} !== ${raw.anchorHmac.expectedHmac}`);
  }

  const sl = raw.signedLicense;
  const signedPayload = (sl.signedFile as { payload: unknown; signature: string }).payload;
  const signature = (sl.signedFile as { signature: string }).signature;
  if (!verifyCanonicalPayload(sl.domainPrefix, signedPayload, signature, sl.publicKeyHex)) {
    throw new Error('Signed license Ed25519 golden vector verification failed');
  }

  const manifest = defineProductLicenseManifest({
    productCode: sl.productCode,
    displayName: 'Golden Sample',
    domainPrefix: sl.domainPrefix,
    requestPrefix: sl.requestPrefix,
    licensePrefix: sl.licensePrefix,
    fileExtension: '.smplic',
    clientCodePrefix: 'SMP',
    clientTypes: ['COMMERCIAL'],
    publicKeyHex: sl.publicKeyHex,
    entitlementSchema: [
      { key: 'maxUnits', label: 'Max Units', type: 'integer', min: 1, max: 500, required: true },
      { key: 'tier', label: 'Tier', type: 'enum', options: ['STANDARD', 'PRO'], required: true },
    ],
  });
  const engine = new LicenseEngine({
    manifest,
    anchorStores: [new MemoryAnchorStore()],
    useOsAnchors: false,
    nowSec: () => sl.nowUtc,
    fingerprintOverride: fp,
  });
  const ev = await engine.evaluate(sl.compactToken);
  if (!ev.valid || ev.status !== 'active' || ev.readOnly !== false) {
    throw new Error(`Golden LicenseEngine evaluation failed: ${ev.status} (${ev.reason})`);
  }

  for (const gc of raw.subscriptionGraceCases ?? []) {
    const gManifest = defineProductLicenseManifest({
      ...manifest,
      subscriptionGraceDays: gc.subscriptionGraceDays,
      postGraceMode: gc.postGraceMode,
    });
    const store = new MemoryAnchorStore();
    if (gc.priorHighWaterUtc !== null) {
      const seedEngine = new LicenseEngine({
        manifest: gManifest,
        anchorStores: [store],
        useOsAnchors: false,
        nowSec: () => gc.priorHighWaterUtc!,
        fingerprintOverride: fp,
      });
      await seedEngine.evaluate(sl.compactToken);
    }
    const gEngine = new LicenseEngine({
      manifest: gManifest,
      anchorStores: [store],
      useOsAnchors: false,
      nowSec: () => gc.nowUtc,
      fingerprintOverride: fp,
    });
    const gEv = await gEngine.evaluate(sl.compactToken);
    if (
      gEv.valid !== gc.expectedValid ||
      gEv.status !== gc.expectedStatus ||
      gEv.readOnly !== gc.expectedReadOnly ||
      gEv.graceEndsAt !== gc.expectedGraceEndsAt ||
      gEv.graceDaysRemaining !== gc.expectedGraceDaysRemaining ||
      Boolean(gEv.entitlements) !== gc.expectedHasEntitlements ||
      gEv.clockTampered !== gc.expectedClockTampered
    ) {
      throw new Error(
        `Grace vector "${gc.name}" mismatch: got ${JSON.stringify(gEv)} vs expected ${JSON.stringify(gc)}`,
      );
    }
  }
  console.log('Verified TS golden vectors successfully.');
}

if (process.argv.includes('--write')) {
  mkdirSync(dirname(VECTORS_PATH), { recursive: true });
  writeFileSync(VECTORS_PATH, `${JSON.stringify(generateVectors(), null, 2)}\n`, 'utf8');
  console.log(`Generated golden vectors at ${VECTORS_PATH}`);
}
await verifyVectors();
