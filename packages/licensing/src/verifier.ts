import crypto from 'node:crypto';
import {
  FileAnchorStore,
  OsAnchorStore,
  syncMultiAnchors,
  writeRecoveredAnchor,
  type AnchorState,
  type AnchorStore,
} from './clock-guard';
import { signCanonicalPayload, verifyCanonicalPayload } from './crypto';
import {
  decodeLicenseToken,
  encodeLicenseToken,
  encodeRequestToken,
  type LicenseEvaluation,
  type LicensePayload,
  type LicenseRequest,
  type LicenseStatusCode,
  type LicenseType,
  type SignedLicenseFile,
  type StationHardwareFactors,
} from './envelope';
import { collectHardwareFingerprint, computeNoBoardFingerprint } from './fingerprint';
import {
  type ProductLicenseManifest,
  validateEntitlementsForManifest,
} from './manifest';

export function parseIsoUtcSecs(iso: string | null | undefined): number | null {
  if (!iso || typeof iso !== 'string') return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

export interface LicenseEngineOptions {
  manifest: ProductLicenseManifest;
  dataDir?: string;
  anchorStores?: AnchorStore[];
  useOsAnchors?: boolean;
  nowSec?: () => number;
  fingerprintOverride?: StationHardwareFactors;
}

export class LicenseEngine<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
> {
  public readonly manifest: ProductLicenseManifest;
  private readonly anchorStores: AnchorStore[];
  private readonly nowSec: () => number;
  private readonly fingerprintOverride?: StationHardwareFactors;
  private cachedFingerprint: StationHardwareFactors | null = null;

  constructor(options: LicenseEngineOptions) {
    this.manifest = options.manifest;
    this.nowSec = options.nowSec ?? (() => Math.floor(Date.now() / 1000));
    this.fingerprintOverride = options.fingerprintOverride;
    if (options.anchorStores) {
      this.anchorStores = options.anchorStores;
    } else {
      const stores: AnchorStore[] = [];
      if (options.dataDir) {
        stores.push(
          new FileAnchorStore(`${options.dataDir}/.${options.manifest.productCode}-license-anchor.json`),
        );
      }
      if (options.useOsAnchors !== false) {
        stores.push(new OsAnchorStore(options.manifest.productCode));
      }
      this.anchorStores = stores;
    }
  }

  getHardwareFingerprint(): StationHardwareFactors {
    if (this.fingerprintOverride) return this.fingerprintOverride;
    if (!this.cachedFingerprint) {
      this.cachedFingerprint = collectHardwareFingerprint();
    }
    return this.cachedFingerprint;
  }

  createLicenseRequest(input: {
    stationId: string;
    stationName: string;
    appVersion: string;
  }): { request: LicenseRequest; token: string } {
    const fp = this.getHardwareFingerprint();
    const request: LicenseRequest = {
      formatVersion: 1,
      productCode: this.manifest.productCode,
      stationId: input.stationId,
      stationName: input.stationName,
      os: fp.os,
      arch: fp.arch,
      osIdHash: fp.osIdHash,
      boardHash: fp.boardHash,
      stationFingerprint: fp.stationFingerprint,
      appVersion: input.appVersion,
      createdAt: new Date(this.nowSec() * 1000).toISOString(),
    };
    return {
      request,
      token: encodeRequestToken(this.manifest, request),
    };
  }

  async evaluate(
    rawLicense: string | null | undefined,
    opts: { auditFloorUtc?: number; isImportCheck?: boolean; extraConsumedTrialId?: string } = {},
  ): Promise<LicenseEvaluation<TEntitlements>> {
    const fp = this.getHardwareFingerprint();
    const pubKeyHex = this.manifest.publicKeyHex;
    const nowUtc = this.nowSec();
    const trimmed = rawLicense?.trim() || '';

    if (!trimmed) {
      const { anchor, clockTampered, tamperedAnchors } = await syncMultiAnchors({
        stores: this.anchorStores,
        nowUtc,
        fingerprint: fp,
        publicKeyHex: pubKeyHex,
        legacyPublicKeysHex: this.manifest.legacyPublicKeysHex,
        clockToleranceSecs: this.manifest.clockToleranceSecs,
        isTrialContext: true,
        auditFloorUtc: opts.auditFloorUtc,
      });
      const trialEndsUtc = anchor.firstSeenUtc + this.manifest.maxTrialDays * 86_400;
      const trialEndsAt = new Date(trialEndsUtc * 1000).toISOString();

      if (tamperedAnchors) {
        return this.buildEvalResult('tampered', false, {
          licenseType: null,
          expiresAt: trialEndsAt,
          trialEndsAt,
          trialBurned: true,
          fp,
          reason: 'License anti-tamper anchor verification failed',
        });
      }
      if (clockTampered || anchor.trialBurned || nowUtc > trialEndsUtc) {
        return this.buildEvalResult(clockTampered ? 'clock_tampered' : 'expired', false, {
          licenseType: 'trial',
          expiresAt: trialEndsAt,
          trialEndsAt,
          clockTampered,
          trialBurned: true,
          fp,
          reason: clockTampered
            ? 'System clock rollback detected — trial permanently locked'
            : `${this.manifest.maxTrialDays}-day default trial expired — import a valid paid license`,
        });
      }
      const daysRemaining = Math.max(0, Math.ceil((trialEndsUtc - nowUtc) / 86_400));
      return this.buildEvalResult('trial_unactivated', false, {
        licenseType: 'trial',
        expiresAt: trialEndsAt,
        trialEndsAt,
        daysRemaining,
        fp,
        reason: `${this.manifest.maxTrialDays}-day trial window active (${daysRemaining}d left) — import a trial or paid ${this.manifest.fileExtension} license`,
      });
    }

    let signed: SignedLicenseFile<TEntitlements>;
    try {
      signed = decodeLicenseToken<TEntitlements>(this.manifest, trimmed);
    } catch (err) {
      const { anchor, clockTampered } = await syncMultiAnchors({
        stores: this.anchorStores,
        nowUtc,
        fingerprint: fp,
        publicKeyHex: pubKeyHex,
        legacyPublicKeysHex: this.manifest.legacyPublicKeysHex,
        clockToleranceSecs: this.manifest.clockToleranceSecs,
        isTrialContext: false,
        auditFloorUtc: opts.auditFloorUtc,
      });
      return this.buildEvalResult('invalid', false, {
        clockTampered,
        trialBurned: anchor.trialBurned,
        fp,
        reason: err instanceof Error ? err.message : 'Malformed license data',
      });
    }

    const p = signed.payload;
    const isTrial = p.licenseType === 'trial';
    const { anchor, clockTampered, tamperedAnchors } = await syncMultiAnchors({
      stores: this.anchorStores,
      nowUtc,
      fingerprint: fp,
      publicKeyHex: pubKeyHex,
      legacyPublicKeysHex: this.manifest.legacyPublicKeysHex,
      clockToleranceSecs: this.manifest.clockToleranceSecs,
      isTrialContext: isTrial,
      auditFloorUtc: opts.auditFloorUtc,
      extraConsumedTrialId: opts.extraConsumedTrialId,
    });

    if (tamperedAnchors) {
      const isPaidLicense = p.licenseType === 'subscription' || p.licenseType === 'perpetual';
      if (isTrial || !isPaidLicense) {
        return this.buildEvalResult('tampered', false, {
          licenseType: p.licenseType,
          licenseId: p.licenseId,
          customerName: p.customerName,
          orgHash: p.orgHash,
          issuedAt: p.issuedAt,
          expiresAt: p.expiresAt,
          trialBurned: true,
          fp,
          reason: 'License anti-tamper anchor verification failed',
        });
      }

      const recoveryResult = this.validateSignedPayload(
        signed,
        fp,
        nowUtc,
        { ...anchor, trialBurned: true },
        clockTampered,
        Boolean(opts.isImportCheck),
      );
      if (!recoveryResult.valid) {
        if (recoveryResult.readOnly || recoveryResult.status === 'expired_read_only') {
          return this.buildEvalResult('tampered', false, {
            licenseType: p.licenseType,
            licenseId: p.licenseId,
            customerName: p.customerName,
            orgHash: p.orgHash,
            issuedAt: p.issuedAt,
            expiresAt: p.expiresAt,
            trialBurned: true,
            fp,
            reason: 'License anti-tamper anchor verification failed',
          });
        }
        return recoveryResult;
      }

      const issuedUtc = parseIsoUtcSecs(p.issuedAt) ?? nowUtc;
      await writeRecoveredAnchor({
        stores: this.anchorStores,
        nowUtc,
        issuedUtc,
        auditFloorUtc: opts.auditFloorUtc,
        fingerprint: fp,
        publicKeyHex: pubKeyHex,
      });
      return { ...recoveryResult, trialBurned: true };
    }

    return this.validateSignedPayload(
      signed,
      fp,
      nowUtc,
      anchor,
      clockTampered,
      Boolean(opts.isImportCheck),
    );
  }

  private validateSignedPayload(
    signed: SignedLicenseFile<TEntitlements>,
    fp: StationHardwareFactors,
    nowUtc: number,
    anchor: AnchorState,
    clockTampered: boolean,
    isImportCheck: boolean,
  ): LicenseEvaluation<TEntitlements> {
    const p = signed.payload;
    const fail = (status: LicenseStatusCode, reason: string, trialBurned = anchor.trialBurned) =>
      this.buildEvalResult(status, false, {
        licenseType: p.licenseType,
        licenseId: p.licenseId,
        customerName: p.customerName,
        orgHash: p.orgHash,
        issuedAt: p.issuedAt,
        expiresAt: p.expiresAt,
        clockTampered,
        trialBurned,
        fp,
        reason,
      });

    if (p.productCode !== this.manifest.productCode) {
      return fail(
        'invalid',
        `License productCode "${p.productCode}" does not match "${this.manifest.productCode}"`,
      );
    }

    if (
      !verifyCanonicalPayload(
        this.manifest.domainPrefix,
        p,
        signed.signature,
        this.manifest.publicKeyHex,
      )
    ) {
      return fail('invalid', 'Ed25519 signature verification failed');
    }

    try {
      validateEntitlementsForManifest(this.manifest, p.entitlements);
    } catch (err) {
      return fail(
        'invalid',
        `Invalid entitlements for ${this.manifest.productCode}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const noBoardFp = computeNoBoardFingerprint(fp.osIdHash);
    const exactFpMatch =
      p.stationFingerprint.toLowerCase() === fp.stationFingerprint &&
      p.osIdHash.toLowerCase() === fp.osIdHash &&
      (p.boardHash === null
        ? fp.boardHash === null
        : fp.boardHash !== null && p.boardHash.toLowerCase() === fp.boardHash);
    const noBoardMatch =
      p.boardHash === null &&
      p.osIdHash.toLowerCase() === fp.osIdHash &&
      p.stationFingerprint.toLowerCase() === noBoardFp;
    if (!exactFpMatch && !noBoardMatch) {
      return fail(
        'hardware_mismatch',
        `License is bound to a different ${this.manifest.displayName} hardware fingerprint`,
      );
    }

    if (clockTampered) {
      return fail('clock_tampered', 'System clock rollback detected — restore system clock');
    }

    const issuedUtc = parseIsoUtcSecs(p.issuedAt);
    const notBeforeUtc = parseIsoUtcSecs(p.notBefore);
    if (issuedUtc === null || notBeforeUtc === null) {
      return fail('invalid', 'Invalid issuedAt or notBefore timestamp');
    }
    if (nowUtc < notBeforeUtc - this.manifest.clockToleranceSecs) {
      return fail('clock_tampered', 'System clock is earlier than license notBefore window');
    }

    if (p.licenseType === 'trial') {
      if (anchor.trialBurned) {
        return fail('expired', `${this.manifest.maxTrialDays}-day trial has expired or was locked`, true);
      }
      if (isImportCheck && anchor.consumedTrialIds.includes(p.licenseId)) {
        return fail('invalid', 'This trial license was already consumed on this hardware');
      }
      const expUtc = parseIsoUtcSecs(p.expiresAt);
      if (expUtc === null) {
        return fail('invalid', 'Trial license requires expiresAt');
      }
      if (expUtc - issuedUtc > this.manifest.maxTrialDays * 86_400 + 60) {
        return fail(
          'invalid',
          `Trial license duration exceeds strict ${this.manifest.maxTrialDays}-day maximum`,
        );
      }
      const effectiveExpUtc = Math.min(
        expUtc,
        anchor.firstSeenUtc + this.manifest.maxTrialDays * 86_400,
      );
      const trialEndsAt = new Date(effectiveExpUtc * 1000).toISOString();
      if (nowUtc > effectiveExpUtc) {
        return this.buildEvalResult('expired', false, {
          licenseType: 'trial',
          licenseId: p.licenseId,
          customerName: p.customerName,
          orgHash: p.orgHash,
          issuedAt: p.issuedAt,
          expiresAt: trialEndsAt,
          trialEndsAt,
          daysRemaining: 0,
          trialBurned: true,
          fp,
          reason: `${this.manifest.maxTrialDays}-day trial expired`,
        });
      }
      const daysRemaining = Math.max(0, Math.ceil((effectiveExpUtc - nowUtc) / 86_400));
      return this.buildEvalResult('trial_active', true, {
        licenseType: 'trial',
        licenseId: p.licenseId,
        customerName: p.customerName,
        orgHash: p.orgHash,
        entitlements: p.entitlements,
        issuedAt: p.issuedAt,
        expiresAt: trialEndsAt,
        trialEndsAt,
        daysRemaining,
        fp,
        reason: `Trial license active (${daysRemaining}d remaining)`,
      });
    }

    if (p.licenseType === 'subscription') {
      const expUtc = parseIsoUtcSecs(p.expiresAt);
      if (expUtc === null) {
        return fail('invalid', 'Subscription license requires expiresAt');
      }
      const graceDays = Math.max(0, Math.min(90, Math.trunc(this.manifest.subscriptionGraceDays ?? 0)));
      const graceSec = graceDays * 86_400;
      const graceEndsUtc = expUtc + graceSec;
      const graceEndsIso = graceSec > 0 ? new Date(graceEndsUtc * 1000).toISOString() : null;

      if (nowUtc <= expUtc) {
        const daysRemaining = Math.max(0, Math.ceil((expUtc - nowUtc) / 86_400));
        return this.buildEvalResult('active', true, {
          licenseType: 'subscription',
          licenseId: p.licenseId,
          customerName: p.customerName,
          orgHash: p.orgHash,
          entitlements: p.entitlements,
          issuedAt: p.issuedAt,
          expiresAt: p.expiresAt,
          daysRemaining,
          readOnly: false,
          graceEndsAt: graceEndsIso,
          graceDaysRemaining: graceDays,
          trialBurned: anchor.trialBurned,
          fp,
          reason: `Subscription active (${daysRemaining}d remaining)`,
        });
      }

      if (graceSec > 0 && nowUtc <= graceEndsUtc) {
        const graceDaysRemaining = Math.max(1, Math.ceil((graceEndsUtc - nowUtc) / 86_400));
        return this.buildEvalResult('grace_period', true, {
          licenseType: 'subscription',
          licenseId: p.licenseId,
          customerName: p.customerName,
          orgHash: p.orgHash,
          entitlements: p.entitlements,
          issuedAt: p.issuedAt,
          expiresAt: p.expiresAt,
          daysRemaining: 0,
          readOnly: false,
          graceEndsAt: graceEndsIso,
          graceDaysRemaining,
          trialBurned: anchor.trialBurned,
          fp,
          reason: `Subscription in grace period (${graceDaysRemaining}d remaining)`,
        });
      }

      if (this.manifest.postGraceMode === 'read_only') {
        return this.buildEvalResult('expired_read_only', false, {
          licenseType: 'subscription',
          licenseId: p.licenseId,
          customerName: p.customerName,
          orgHash: p.orgHash,
          entitlements: p.entitlements,
          issuedAt: p.issuedAt,
          expiresAt: p.expiresAt,
          daysRemaining: 0,
          readOnly: true,
          graceEndsAt: graceEndsIso ?? p.expiresAt,
          graceDaysRemaining: 0,
          trialBurned: anchor.trialBurned,
          fp,
          reason: 'Subscription license and grace period expired (read-only mode)',
        });
      }

      return this.buildEvalResult('expired', false, {
        licenseType: 'subscription',
        licenseId: p.licenseId,
        customerName: p.customerName,
        orgHash: p.orgHash,
        issuedAt: p.issuedAt,
        expiresAt: p.expiresAt,
        daysRemaining: 0,
        readOnly: false,
        graceEndsAt: graceEndsIso,
        graceDaysRemaining: 0,
        clockTampered,
        trialBurned: anchor.trialBurned,
        fp,
        reason:
          graceSec > 0
            ? 'Subscription license and grace period expired'
            : 'Subscription license expired (zero grace period)',
      });
    }

    if (p.licenseType === 'perpetual') {
      if (p.expiresAt !== null) {
        return fail('invalid', 'Perpetual license must have null expiresAt');
      }
      return this.buildEvalResult('active', true, {
        licenseType: 'perpetual',
        licenseId: p.licenseId,
        customerName: p.customerName,
        orgHash: p.orgHash,
        entitlements: p.entitlements,
        issuedAt: p.issuedAt,
        expiresAt: null,
        daysRemaining: 36500,
        trialBurned: anchor.trialBurned,
        fp,
        reason: 'Perpetual license active',
      });
    }

    return fail('invalid', `Unknown licenseType "${String(p.licenseType)}"`);
  }

  private buildEvalResult(
    status: LicenseStatusCode,
    valid: boolean,
    extra: {
      fp: StationHardwareFactors;
      reason: string;
      licenseType?: LicenseType | null;
      licenseId?: string | null;
      customerName?: string | null;
      orgHash?: string | null;
      entitlements?: TEntitlements | null;
      issuedAt?: string | null;
      expiresAt?: string | null;
      trialEndsAt?: string | null;
      daysRemaining?: number;
      readOnly?: boolean;
      graceEndsAt?: string | null;
      graceDaysRemaining?: number;
      clockTampered?: boolean;
      trialBurned?: boolean;
    },
  ): LicenseEvaluation<TEntitlements> {
    return {
      valid,
      status,
      productCode: this.manifest.productCode,
      licenseType: extra.licenseType ?? null,
      licenseId: extra.licenseId ?? null,
      customerName: extra.customerName ?? null,
      orgHash: extra.orgHash ?? null,
      entitlements: extra.entitlements ?? null,
      issuedAt: extra.issuedAt ?? null,
      expiresAt: extra.expiresAt ?? null,
      trialEndsAt: extra.trialEndsAt ?? null,
      daysRemaining: extra.daysRemaining ?? 0,
      readOnly: extra.readOnly ?? false,
      graceEndsAt: extra.graceEndsAt ?? null,
      graceDaysRemaining: extra.graceDaysRemaining ?? 0,
      clockTampered: extra.clockTampered ?? false,
      trialBurned: extra.trialBurned ?? false,
      stationFingerprint: extra.fp.stationFingerprint,
      reason: extra.reason,
    };
  }
}

export function issueSignedLicense<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
>(params: {
  manifest: ProductLicenseManifest;
  request: LicenseRequest;
  licenseType: LicenseType;
  customerName: string;
  entitlements: TEntitlements;
  privateKey: crypto.KeyObject;
  publicKeyHex?: string;
  days?: number;
  expiresAt?: string | null;
  licenseId?: string;
  minAppVersion?: string;
  now?: Date;
}): {
  signedFile: SignedLicenseFile<TEntitlements>;
  compactToken: string;
  licenseId: string;
  expiresAt: string | null;
} {
  const { manifest, request, licenseType, privateKey } = params;
  const pubHex = (params.publicKeyHex || manifest.publicKeyHex).trim().toLowerCase();
  const validatedEntitlements = validateEntitlementsForManifest(
    manifest,
    params.entitlements,
  ) as TEntitlements;

  const now = params.now ?? new Date();
  const issuedAt = now.toISOString();
  const notBefore = new Date(now.getTime() - 5 * 60_000).toISOString();

  let expiresAt: string | null = null;
  if (licenseType === 'trial') {
    const days = params.days ?? manifest.maxTrialDays;
    if (!Number.isFinite(days) || days <= 0 || days > manifest.maxTrialDays) {
      throw new Error(`Trial licenses strictly require 1..${manifest.maxTrialDays} days.`);
    }
    expiresAt = new Date(now.getTime() + days * 86_400_000).toISOString();
  } else if (licenseType === 'subscription') {
    if (params.expiresAt) {
      const expMs = Date.parse(params.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= now.getTime()) {
        throw new Error('Subscription expiration date must be in the future.');
      }
      expiresAt = new Date(expMs).toISOString();
    } else {
      const days = params.days ?? 365;
      if (!Number.isFinite(days) || days < 1 || days > 36500) {
        throw new Error('Subscription duration must be between 1 and 36500 days.');
      }
      expiresAt = new Date(now.getTime() + days * 86_400_000).toISOString();
    }
  } else if (params.days !== undefined) {
    throw new Error('Perpetual licenses must not specify days.');
  }

  const customerName = params.customerName.trim() || request.stationName;
  const orgHash = crypto
    .createHash('sha256')
    .update(customerName.toLowerCase(), 'utf8')
    .digest('hex');

  const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
  const datePart = issuedAt.slice(0, 10).replace(/-/g, '');
  const licenseId =
    params.licenseId || `${manifest.clientCodePrefix}-${datePart}-${rand}`;

  const payload: LicensePayload<TEntitlements> = {
    productCode: manifest.productCode,
    licenseId,
    licenseType,
    customerName,
    orgHash,
    stationFingerprint: request.stationFingerprint,
    osIdHash: request.osIdHash,
    boardHash: request.boardHash,
    issuedAt,
    notBefore,
    expiresAt,
    minAppVersion: params.minAppVersion || manifest.minAppVersion,
    entitlements: validatedEntitlements,
  };

  const signature = signCanonicalPayload(manifest.domainPrefix, payload, privateKey);
  if (!verifyCanonicalPayload(manifest.domainPrefix, payload, signature, pubHex)) {
    throw new Error('Ed25519 self-verification failed against manifest publicKeyHex.');
  }

  const signedFile: SignedLicenseFile<TEntitlements> = {
    formatVersion: 1,
    productCode: manifest.productCode,
    payload,
    signature,
  };

  return {
    signedFile,
    compactToken: encodeLicenseToken(manifest, signedFile),
    licenseId,
    expiresAt,
  };
}
