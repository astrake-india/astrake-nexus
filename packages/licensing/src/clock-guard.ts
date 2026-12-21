import crypto from 'node:crypto';
import { execFile, execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import type { StationHardwareFactors } from './envelope';
import { computeNoBoardFingerprint } from './fingerprint';

export interface AnchorState {
  firstSeenUtc: number;
  highWaterUtc: number;
  trialBurned: boolean;
  consumedTrialIds: string[];
  hmac: string;
}

export interface AnchorStore {
  readAnchors(): Promise<string[]> | string[];
  writeAnchor(jsonStr: string, state: AnchorState): Promise<void> | void;
}

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function computeAnchorHmac(
  stationFingerprint: string,
  pubKeyHex: string,
  firstSeenUtc: number,
  highWaterUtc: number,
  trialBurned: boolean,
  consumedTrialIds: string[],
): string {
  const keyMaterial = sha256Hex(
    `astrake-anchor-v1:${stationFingerprint.toLowerCase()}:${pubKeyHex.toLowerCase()}`,
  );
  const ids = Array.from(new Set(consumedTrialIds)).sort();
  const msg = `${firstSeenUtc}|${highWaterUtc}|${trialBurned ? 1 : 0}|${ids.join(',')}`;
  return crypto
    .createHmac('sha256', Buffer.from(keyMaterial, 'utf8'))
    .update(msg, 'utf8')
    .digest('hex');
}

export function verifyAnchorState(
  anchor: AnchorState,
  stationFingerprint: string,
  pubKeyHex: string,
): boolean {
  if (
    typeof anchor.firstSeenUtc !== 'number' ||
    typeof anchor.highWaterUtc !== 'number' ||
    typeof anchor.trialBurned !== 'boolean' ||
    !Array.isArray(anchor.consumedTrialIds) ||
    typeof anchor.hmac !== 'string'
  ) {
    return false;
  }
  const expected = computeAnchorHmac(
    stationFingerprint,
    pubKeyHex,
    anchor.firstSeenUtc,
    anchor.highWaterUtc,
    anchor.trialBurned,
    anchor.consumedTrialIds.map(String),
  );
  return expected === anchor.hmac.toLowerCase();
}

export function writeFileAtomic(filePath: string, content: string): void {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  writeFileSync(tmpPath, content, 'utf8');
  try {
    renameSync(tmpPath, filePath);
  } catch {
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    writeFileSync(filePath, content, 'utf8');
  }
}

export class FileAnchorStore implements AnchorStore {
  constructor(private readonly filePath: string) {}

  readAnchors(): string[] {
    try {
      if (existsSync(this.filePath)) {
        return [readFileSync(this.filePath, 'utf8')];
      }
    } catch {
      // ignore unreadable anchor
    }
    return [];
  }

  writeAnchor(jsonStr: string): void {
    try {
      writeFileAtomic(this.filePath, jsonStr);
    } catch {
      // best-effort for restricted OS directories
    }
  }
}

export class OsAnchorStore implements AnchorStore {
  private readonly regSubkey: string;
  private readonly filePaths: string[];
  private cachedRegAnchor: string | null | undefined = undefined;
  private cachedRegReadAtMs = 0;
  private lastRegWriteSig = '';
  private lastRegWriteUtc = 0;

  constructor(
    private readonly productCode: string,
    private readonly platform = process.platform,
  ) {
    const cleanProd = productCode.toUpperCase().replace(/[^A-Z0-9_-]/g, '');
    this.regSubkey = `HKCU\\Software\\Astrake\\${cleanProd}`;
    if (platform === 'win32') {
      const progData = process.env.ProgramData?.trim();
      this.filePaths = progData ? [join(progData, 'Astrake', cleanProd, '.anchor')] : [];
    } else {
      this.filePaths = [
        join(homedir(), '.local', 'share', `.astrake-${productCode}-anchor`),
        `/var/lib/astrake/${productCode}/.anchor`,
      ];
    }
  }

  readAnchors(): string[] {
    const out: string[] = [];
    for (const p of this.filePaths) {
      try {
        if (existsSync(p)) out.push(readFileSync(p, 'utf8'));
      } catch {
        // ignore
      }
    }
    if (this.platform === 'win32') {
      const nowMs = Date.now();
      if (this.cachedRegAnchor === undefined || nowMs - this.cachedRegReadAtMs >= 60_000) {
        try {
          const raw = execFileSync('reg', ['query', this.regSubkey, '/v', 'LicenseAnchor'], {
            encoding: 'utf8',
            windowsHide: true,
            timeout: 2500,
          });
          const m = /LicenseAnchor\s+REG_SZ\s+([^\r\n]+)/i.exec(raw);
          this.cachedRegAnchor = m?.[1]?.trim() || null;
        } catch {
          this.cachedRegAnchor = null;
        }
        this.cachedRegReadAtMs = nowMs;
      }
      if (this.cachedRegAnchor) out.push(this.cachedRegAnchor);
    }
    return out;
  }

  writeAnchor(jsonStr: string, state: AnchorState): void {
    for (const p of this.filePaths) {
      try {
        writeFileAtomic(p, jsonStr);
      } catch {
        // best-effort for system paths
      }
    }
    if (this.platform === 'win32') {
      const sig = `${state.firstSeenUtc}|${state.trialBurned ? 1 : 0}|${state.consumedTrialIds.join(',')}`;
      if (sig !== this.lastRegWriteSig || Math.abs(state.highWaterUtc - this.lastRegWriteUtc) >= 60) {
        this.lastRegWriteSig = sig;
        this.lastRegWriteUtc = state.highWaterUtc;
        this.cachedRegAnchor = jsonStr;
        this.cachedRegReadAtMs = Date.now();
        execFile(
          'reg',
          [
            'add',
            this.regSubkey,
            '/v',
            'LicenseAnchor',
            '/t',
            'REG_SZ',
            '/d',
            jsonStr,
            '/f',
          ],
          { windowsHide: true, timeout: 2500 },
          () => {},
        );
      }
    }
  }
}

export class MemoryAnchorStore implements AnchorStore {
  public current: string | null = null;

  constructor(initial?: string | null) {
    if (initial) this.current = initial;
  }

  readAnchors(): string[] {
    return this.current ? [this.current] : [];
  }

  writeAnchor(jsonStr: string): void {
    this.current = jsonStr;
  }
}

export interface CallbackAnchorStoreOptions {
  read: () => Promise<string | string[] | null | undefined> | string | string[] | null | undefined;
  write: (jsonStr: string, state: AnchorState) => Promise<void> | void;
}

export class CallbackAnchorStore implements AnchorStore {
  constructor(private readonly opts: CallbackAnchorStoreOptions) {}

  async readAnchors(): Promise<string[]> {
    try {
      const res = await this.opts.read();
      if (!res) return [];
      if (Array.isArray(res)) {
        return res.filter((s): s is string => typeof s === 'string' && s.trim().length > 0);
      }
      return typeof res === 'string' && res.trim().length > 0 ? [res] : [];
    } catch {
      return [];
    }
  }

  async writeAnchor(jsonStr: string, state: AnchorState): Promise<void> {
    try {
      await this.opts.write(jsonStr, state);
    } catch {
      // best-effort anchor write
    }
  }
}

export async function syncMultiAnchors(params: {
  stores: AnchorStore[];
  nowUtc: number;
  fingerprint: StationHardwareFactors;
  publicKeyHex: string;
  legacyPublicKeysHex?: string[];
  clockToleranceSecs: number;
  isTrialContext: boolean;
  auditFloorUtc?: number;
  extraConsumedTrialId?: string;
}): Promise<{ anchor: AnchorState; clockTampered: boolean; tamperedAnchors: boolean }> {
  const {
    stores,
    nowUtc,
    fingerprint,
    publicKeyHex,
    legacyPublicKeysHex,
    clockToleranceSecs,
    isTrialContext,
    auditFloorUtc = 0,
    extraConsumedTrialId,
  } = params;

  const candidatePubKeys = Array.from(
    new Set([publicKeyHex, ...(legacyPublicKeysHex ?? [])].map((k) => k.trim().toLowerCase()).filter(Boolean)),
  );

  const rawCandidates: string[] = [];
  for (const store of stores) {
    const items = await store.readAnchors();
    rawCandidates.push(...items);
  }

  const valid: AnchorState[] = [];
  const noBoardFp =
    fingerprint.boardHash !== null ? computeNoBoardFingerprint(fingerprint.osIdHash) : null;
  let anyCorrupt = false;

  for (const raw of rawCandidates) {
    try {
      const parsed = JSON.parse(raw.trim()) as AnchorState;
      const isValid = candidatePubKeys.some(
        (key) =>
          verifyAnchorState(parsed, fingerprint.stationFingerprint, key) ||
          (noBoardFp !== null && verifyAnchorState(parsed, noBoardFp, key)),
      );
      if (isValid) {
        valid.push(parsed);
      } else {
        anyCorrupt = true;
      }
    } catch {
      anyCorrupt = true;
    }
  }

  const tamperedAnchors = anyCorrupt && valid.length === 0;
  let firstSeenUtc = nowUtc;
  let highWaterUtc = Math.max(nowUtc, auditFloorUtc);
  let trialBurned = false;
  const idSet = new Set<string>();

  if (valid.length > 0) {
    firstSeenUtc = Math.min(...valid.map((a) => a.firstSeenUtc));
    highWaterUtc = Math.max(auditFloorUtc, ...valid.map((a) => a.highWaterUtc));
    trialBurned = valid.some((a) => a.trialBurned);
    for (const a of valid) {
      for (const id of a.consumedTrialIds) idSet.add(id);
    }
  }
  if (extraConsumedTrialId) {
    idSet.add(extraConsumedTrialId);
  }

  const clockTampered = nowUtc < highWaterUtc - clockToleranceSecs;
  if (clockTampered && isTrialContext) {
    trialBurned = true;
  }
  if (nowUtc > highWaterUtc) {
    highWaterUtc = nowUtc;
  }

  const consumedTrialIds = Array.from(idSet).sort();
  const hmac = computeAnchorHmac(
    fingerprint.stationFingerprint,
    publicKeyHex,
    firstSeenUtc,
    highWaterUtc,
    trialBurned,
    consumedTrialIds,
  );
  const merged: AnchorState = {
    firstSeenUtc,
    highWaterUtc,
    trialBurned,
    consumedTrialIds,
    hmac,
  };

  if (!tamperedAnchors) {
    const jsonStr = JSON.stringify(merged);
    for (const store of stores) {
      try {
        await store.writeAnchor(jsonStr, merged);
      } catch {
        // best-effort anchor write
      }
    }
  }

  return { anchor: merged, clockTampered, tamperedAnchors };
}

export async function writeRecoveredAnchor(params: {
  stores: AnchorStore[];
  nowUtc: number;
  issuedUtc: number;
  auditFloorUtc?: number;
  fingerprint: StationHardwareFactors;
  publicKeyHex: string;
}): Promise<AnchorState> {
  const { stores, nowUtc, issuedUtc, auditFloorUtc = 0, fingerprint, publicKeyHex } = params;
  const firstSeenUtc = Math.min(nowUtc, issuedUtc);
  const highWaterUtc = Math.max(nowUtc, auditFloorUtc, issuedUtc);
  const trialBurned = true;
  const consumedTrialIds: string[] = [];
  const hmac = computeAnchorHmac(
    fingerprint.stationFingerprint,
    publicKeyHex,
    firstSeenUtc,
    highWaterUtc,
    trialBurned,
    consumedTrialIds,
  );
  const recovered: AnchorState = {
    firstSeenUtc,
    highWaterUtc,
    trialBurned,
    consumedTrialIds,
    hmac,
  };
  const jsonStr = JSON.stringify(recovered);
  for (const store of stores) {
    try {
      await store.writeAnchor(jsonStr, recovered);
    } catch {
      // best-effort anchor write
    }
  }
  return recovered;
}
