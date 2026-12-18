import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import type { StationHardwareFactors } from './envelope';

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function isPlaceholderHwId(raw?: string | null): boolean {
  if (!raw) return true;
  const norm = raw.trim().toLowerCase();
  if (norm.length < 4) return true;
  if (
    norm === '00000000-0000-0000-0000-000000000000' ||
    norm === 'ffffffff-ffff-ffff-ffff-ffffffffffff' ||
    norm === 'to be filled by o.e.m.' ||
    norm === 'default string' ||
    norm === 'not specified' ||
    norm === 'system serial number' ||
    norm === 'none' ||
    norm === 'invalid' ||
    norm === 'n/a' ||
    norm === 'na'
  ) {
    return true;
  }
  const stripped = norm.replace(/[-\s]/g, '');
  if (!stripped) return true;
  const first = stripped[0]!;
  return stripped.split('').every((ch) => ch === first);
}

export function parseSmbiosType1Uuid(buf: Uint8Array): string | null {
  if (buf.length < 12) return null;
  const major = buf[1]!;
  const minor = buf[2]!;
  const isMixedEndian = major > 2 || (major === 2 && minor >= 6);
  const hexByte = (b: number) => b.toString(16).padStart(2, '0').toUpperCase();

  let off = 8;
  while (off + 4 <= buf.length) {
    const structType = buf[off]!;
    const len = buf[off + 1]!;
    if (len < 4) break;
    if (structType === 1 && len >= 24 && off + 24 <= buf.length) {
      const u = buf.subarray(off + 8, off + 24);
      const uuid = isMixedEndian
        ? `${hexByte(u[3]!)}${hexByte(u[2]!)}${hexByte(u[1]!)}${hexByte(u[0]!)}-${hexByte(u[5]!)}${hexByte(u[4]!)}-${hexByte(u[7]!)}${hexByte(u[6]!)}-${hexByte(u[8]!)}${hexByte(u[9]!)}-${hexByte(u[10]!)}${hexByte(u[11]!)}${hexByte(u[12]!)}${hexByte(u[13]!)}${hexByte(u[14]!)}${hexByte(u[15]!)}`
        : `${hexByte(u[0]!)}${hexByte(u[1]!)}${hexByte(u[2]!)}${hexByte(u[3]!)}-${hexByte(u[4]!)}${hexByte(u[5]!)}-${hexByte(u[6]!)}${hexByte(u[7]!)}-${hexByte(u[8]!)}${hexByte(u[9]!)}-${hexByte(u[10]!)}${hexByte(u[11]!)}${hexByte(u[12]!)}${hexByte(u[13]!)}${hexByte(u[14]!)}${hexByte(u[15]!)}`;
      return isPlaceholderHwId(uuid) ? null : uuid;
    }
    off += len;
    while (off + 1 < buf.length && !(buf[off] === 0 && buf[off + 1] === 0)) {
      off++;
    }
    off += 2;
  }
  return null;
}

export interface FfiLoader {
  dlopen: (
    path: string,
    symbols: Record<string, { args: unknown[]; returns: unknown }>,
  ) => { symbols: { GetSystemFirmwareTable: (a: number, b: number, c: unknown, d: number) => number } };
  FFIType: { u32: unknown; ptr: unknown };
  ptr: (buf: Uint8Array) => unknown;
}

export function readWindowsSmbiosUuidNative(
  platform = process.platform,
  ffiMod?: FfiLoader,
): string | null {
  if (platform !== 'win32') return null;
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { dlopen, FFIType, ptr } = (ffiMod || require('bun:ffi')) as FfiLoader;
    const k32 = dlopen('kernel32.dll', {
      GetSystemFirmwareTable: {
        args: [FFIType.u32, FFIType.u32, FFIType.ptr, FFIType.u32],
        returns: FFIType.u32,
      },
    });
    const RSMB = 0x52534d42;
    const size = k32.symbols.GetSystemFirmwareTable(RSMB, 0, null, 0);
    if (!size || size < 12) return null;
    const buf = new Uint8Array(size);
    const written = k32.symbols.GetSystemFirmwareTable(RSMB, 0, ptr(buf), size);
    if (!written || written < 12) return null;
    return parseSmbiosType1Uuid(buf.subarray(0, written));
  } catch {
    return null;
  }
}

export function computeNoBoardFingerprint(osIdHash: string): string {
  return sha256Hex(`astrake-fp-v1:${osIdHash.trim().toLowerCase()}:none`);
}

export function computeHardwareFingerprintFromRaw(
  osId: string,
  boardId: string | null,
  platform = process.platform,
  arch = process.arch,
): StationHardwareFactors {
  const normOs = osId.trim().toLowerCase();
  const osIdHash = sha256Hex(`astrake-fp-os-v1:${normOs}`);
  const cleanBoard = boardId && !isPlaceholderHwId(boardId) ? boardId.trim().toLowerCase() : null;
  const boardHash = cleanBoard ? sha256Hex(`astrake-fp-board-v1:${cleanBoard}`) : null;
  const stationFingerprint = sha256Hex(`astrake-fp-v1:${osIdHash}:${boardHash ?? 'none'}`);
  return {
    osIdHash,
    boardHash,
    stationFingerprint,
    os: platform,
    arch,
  };
}

export interface HardwareIdDeps {
  execSyncFn?: typeof execFileSync;
  existsFn?: typeof existsSync;
  readFileFn?: (path: string) => string;
  readSmbiosUuidFn?: () => string | null;
  env?: NodeJS.ProcessEnv;
}

export function collectRawHardwareIds(
  platform = process.platform,
  deps: HardwareIdDeps = {},
): { osId: string; boardId: string | null } {
  const execFn = deps.execSyncFn || execFileSync;
  const existsFn = deps.existsFn || existsSync;
  const readFn = deps.readFileFn || ((p: string) => readFileSync(p, 'utf8'));
  const env = deps.env || process.env;

  if (platform === 'win32') {
    let osId = env.COMPUTERNAME || 'unknown-win-host';
    let boardId: string | null = null;
    try {
      const regOut = execFn(
        'reg',
        ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'],
        { encoding: 'utf8', windowsHide: true, timeout: 10_000 },
      );
      const match = /MachineGuid\s+REG_SZ\s+([^\r\n]+)/i.exec(regOut);
      if (match?.[1]?.trim()) {
        osId = match[1].trim();
      }
    } catch {
      // fallback to COMPUTERNAME
    }
    const nativeUuid = deps.readSmbiosUuidFn
      ? deps.readSmbiosUuidFn()
      : !deps.execSyncFn
        ? readWindowsSmbiosUuidNative(platform)
        : null;
    if (nativeUuid && !isPlaceholderHwId(nativeUuid)) {
      boardId = nativeUuid.trim();
    }
    if (!boardId) {
      try {
        const uuidOut = execFn(
          'powershell',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            '(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID',
          ],
          { encoding: 'utf8', windowsHide: true, timeout: 15_000 },
        );
        const trimmed = uuidOut.trim();
        if (!isPlaceholderHwId(trimmed)) {
          boardId = trimmed;
        }
      } catch {
        // boardId optional
      }
    }
    return { osId, boardId };
  }

  let osId = env.HOSTNAME || 'unknown-unix-host';
  for (const p of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
    if (!existsFn(p)) continue;
    try {
      const content = readFn(p).trim();
      if (content) {
        osId = content;
        break;
      }
    } catch {
      // ignore EACCES / unreadable sysfs paths
    }
  }
  let boardId: string | null = null;
  for (const p of ['/sys/class/dmi/id/product_uuid', '/sys/class/dmi/id/board_serial']) {
    if (!existsFn(p)) continue;
    try {
      const content = readFn(p).trim();
      if (!isPlaceholderHwId(content)) {
        boardId = content;
        break;
      }
    } catch {
      // DMI UUIDs on Linux are 0400 root-only on many kernels/VMs
    }
  }
  return { osId, boardId };
}

export function collectHardwareFingerprint(
  platform = process.platform,
  arch = process.arch,
  deps: HardwareIdDeps = {},
): StationHardwareFactors {
  const raw = collectRawHardwareIds(platform, deps);
  return computeHardwareFingerprintFromRaw(raw.osId, raw.boardId, platform, arch);
}
