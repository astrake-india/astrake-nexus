import { fromBase64Url, toBase64Url } from './canonical';
import type { ProductLicenseManifest } from './manifest';

export type LicenseType = 'trial' | 'subscription' | 'perpetual';

export type LicenseStatusCode =
  | 'trial_unactivated'
  | 'trial_active'
  | 'active'
  | 'grace_period'
  | 'expired_read_only'
  | 'expired'
  | 'clock_tampered'
  | 'hardware_mismatch'
  | 'tampered'
  | 'invalid';

export interface StationHardwareFactors {
  osIdHash: string;
  boardHash: string | null;
  stationFingerprint: string;
  os: string;
  arch: string;
}

export interface LicenseRequest {
  formatVersion: 1;
  productCode: string;
  stationId: string;
  stationName: string;
  os: string;
  arch: string;
  osIdHash: string;
  boardHash: string | null;
  stationFingerprint: string;
  appVersion: string;
  createdAt: string;
}

export interface LicensePayload<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
> {
  productCode: string;
  licenseId: string;
  licenseType: LicenseType;
  customerName: string;
  orgHash: string;
  stationFingerprint: string;
  osIdHash: string;
  boardHash: string | null;
  issuedAt: string;
  notBefore: string;
  expiresAt: string | null;
  minAppVersion: string;
  entitlements: TEntitlements;
}

export interface SignedLicenseFile<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
> {
  formatVersion: 1;
  productCode: string;
  payload: LicensePayload<TEntitlements>;
  signature: string;
}

export interface LicenseEvaluation<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
> {
  valid: boolean;
  status: LicenseStatusCode;
  productCode: string;
  licenseType: LicenseType | null;
  licenseId: string | null;
  customerName: string | null;
  orgHash: string | null;
  entitlements: TEntitlements | null;
  issuedAt: string | null;
  expiresAt: string | null;
  trialEndsAt: string | null;
  daysRemaining: number;
  readOnly: boolean;
  graceEndsAt: string | null;
  graceDaysRemaining: number;
  clockTampered: boolean;
  trialBurned: boolean;
  stationFingerprint: string;
  reason: string;
}

export function encodeRequestToken(
  manifest: Pick<ProductLicenseManifest, 'requestPrefix'>,
  req: LicenseRequest,
): string {
  return `${manifest.requestPrefix}.${toBase64Url(JSON.stringify(req))}`;
}

export function decodeRequestToken(
  manifest: Pick<ProductLicenseManifest, 'productCode' | 'requestPrefix' | 'displayName'>,
  raw: string,
): LicenseRequest {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Empty ${manifest.displayName} license request.`);
  }
  const tokenPrefix = `${manifest.requestPrefix}.`;
  let jsonText: string;
  if (trimmed.startsWith('{')) {
    jsonText = trimmed;
  } else if (trimmed.startsWith(tokenPrefix)) {
    jsonText = fromBase64Url(trimmed.slice(tokenPrefix.length));
  } else {
    throw new Error(
      `Invalid request prefix for ${manifest.productCode}; expected "${tokenPrefix}..." or JSON.`,
    );
  }

  const parsed = JSON.parse(jsonText) as Partial<LicenseRequest>;
  if (
    !parsed ||
    parsed.formatVersion !== 1 ||
    typeof parsed.stationFingerprint !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(parsed.stationFingerprint) ||
    typeof parsed.osIdHash !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(parsed.osIdHash)
  ) {
    throw new Error(`Malformed ${manifest.displayName} license request payload.`);
  }
  if (parsed.productCode && parsed.productCode !== manifest.productCode) {
    throw new Error(
      `Request productCode "${parsed.productCode}" does not match "${manifest.productCode}".`,
    );
  }

  return {
    formatVersion: 1,
    productCode: manifest.productCode,
    stationId: String(parsed.stationId || ''),
    stationName: String(parsed.stationName || `${manifest.displayName} Node`),
    os: String(parsed.os || ''),
    arch: String(parsed.arch || ''),
    osIdHash: parsed.osIdHash.toLowerCase(),
    boardHash:
      typeof parsed.boardHash === 'string' && parsed.boardHash
        ? parsed.boardHash.toLowerCase()
        : null,
    stationFingerprint: parsed.stationFingerprint.toLowerCase(),
    appVersion: String(parsed.appVersion || ''),
    createdAt: String(parsed.createdAt || ''),
  };
}

export function encodeLicenseToken<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
>(
  manifest: Pick<ProductLicenseManifest, 'licensePrefix'>,
  lic: SignedLicenseFile<TEntitlements>,
): string {
  return `${manifest.licensePrefix}.${toBase64Url(JSON.stringify(lic))}`;
}

export function decodeLicenseToken<
  TEntitlements extends Record<string, unknown> = Record<string, unknown>,
>(
  manifest: Pick<ProductLicenseManifest, 'productCode' | 'licensePrefix' | 'displayName'>,
  raw: string,
): SignedLicenseFile<TEntitlements> {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Empty ${manifest.displayName} license input.`);
  }
  const tokenPrefix = `${manifest.licensePrefix}.`;
  let jsonText: string;
  if (trimmed.startsWith('{')) {
    jsonText = trimmed;
  } else if (trimmed.startsWith(tokenPrefix)) {
    jsonText = fromBase64Url(trimmed.slice(tokenPrefix.length));
  } else {
    throw new Error(
      `Invalid license prefix for ${manifest.productCode}; expected "${tokenPrefix}..." or JSON.`,
    );
  }

  const parsed = JSON.parse(jsonText) as Partial<SignedLicenseFile<TEntitlements>>;
  if (
    !parsed ||
    parsed.formatVersion !== 1 ||
    !parsed.payload ||
    typeof parsed.signature !== 'string'
  ) {
    throw new Error(`Invalid ${manifest.displayName} license format.`);
  }
  const prod = parsed.productCode || parsed.payload.productCode;
  if (prod && prod !== manifest.productCode) {
    throw new Error(
      `License productCode "${prod}" does not match "${manifest.productCode}".`,
    );
  }
  return parsed as SignedLicenseFile<TEntitlements>;
}

export interface InspectedToken {
  kind: 'request' | 'license';
  prefix: string | null;
  productCode: string | null;
  data: unknown;
}

export function inspectAnyToken(raw: string): InspectedToken {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Empty token input.');

  let prefix: string | null = null;
  let jsonText = trimmed;
  if (!trimmed.startsWith('{')) {
    const dotIdx = trimmed.indexOf('.');
    if (dotIdx <= 0) {
      throw new Error('Token must be JSON or formatted as <PREFIX>.<base64url>.');
    }
    prefix = trimmed.slice(0, dotIdx);
    jsonText = fromBase64Url(trimmed.slice(dotIdx + 1));
  }
  const data = JSON.parse(jsonText) as Record<string, unknown>;
  const isLicense = Boolean(data && typeof data === 'object' && 'payload' in data && 'signature' in data);
  const payloadObj = isLicense ? (data.payload as Record<string, unknown> | undefined) : data;
  const productCode =
    typeof data.productCode === 'string'
      ? data.productCode
      : typeof payloadObj?.productCode === 'string'
        ? payloadObj.productCode
        : null;
  return {
    kind: isLicense ? 'license' : 'request',
    prefix,
    productCode,
    data,
  };
}
