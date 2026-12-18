#!/usr/bin/env bun
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  LicenseEngine,
  MemoryAnchorStore,
  decodeLicenseToken,
  encodeLicenseToken,
  encodeRequestToken,
  generateEd25519KeyPair,
  inspectAnyToken,
  issueSignedLicense,
  loadManifestFile,
  runLicenseDoctor,
  scaffoldLicensingFiles,
  type LicenseRequest,
  type LicenseType,
} from '../src/index';

function getArg(args: string[], flag: string): string | undefined {
  const eq = args.find((a) => a.startsWith(`${flag}=`));
  if (eq) return eq.slice(flag.length + 1);
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function out(jsonMode: boolean, data: unknown, humanText: string): void {
  if (jsonMode) console.log(JSON.stringify(data, null, 2));
  else console.log(humanText);
}

function fail(jsonMode: boolean, message: string, code = 'CLI_ERROR'): never {
  if (jsonMode) console.error(JSON.stringify({ ok: false, error: message, code }, null, 2));
  else console.error(`Error [${code}]: ${message}`);
  process.exit(1);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];
  const jsonMode = hasFlag(args, '--json');

  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(`astrake-license — Multi-Product Air-Gapped Licensing Client CLI

Commands:
  init       --product <code> [--name <name>] [--dir <path>] [--rust] [--force] [--json]
  verify     [--manifest ./astrake.product.json] (--license <file> | --token <token>) [--json]
  inspect    (<token-or-file>) [--json]
  dev-token  [--manifest ./astrake.product.json] [--entitlements <json>] [--type <trial|subscription|perpetual>] [--days <n>] [--json]
  doctor     [--dir <path>] [--manifest <path>] [--json]
`);
    process.exit(0);
  }

  switch (cmd) {
    case 'init': {
      const productCode = getArg(args, '--product');
      if (!productCode) fail(jsonMode, '--product <code> is required');
      const res = scaffoldLicensingFiles({
        targetDir: getArg(args, '--dir') || process.cwd(),
        productCode,
        displayName: getArg(args, '--name'),
        withRust: hasFlag(args, '--rust'),
        force: hasFlag(args, '--force'),
      });
      out(
        jsonMode,
        { ok: true, ...res },
        `Initialized licensing files for "${res.manifest.productCode}" at ${res.manifestPath}`,
      );
      break;
    }

    case 'verify': {
      const manifestPath = resolve(getArg(args, '--manifest') || './astrake.product.json');
      const manifest = loadManifestFile(manifestPath);
      const licFile = getArg(args, '--license');
      const licToken = getArg(args, '--token');
      const rawLic = licToken
        ? licToken
        : licFile
          ? readFileSync(resolve(licFile), 'utf8')
          : fail(jsonMode, 'Either --license <file> or --token <token> is required');
      const decoded = decodeLicenseToken(manifest, rawLic);
      const engine = new LicenseEngine({
        manifest,
        anchorStores: [new MemoryAnchorStore()],
        useOsAnchors: false,
        fingerprintOverride: {
          osIdHash: decoded.payload.osIdHash,
          boardHash: decoded.payload.boardHash,
          stationFingerprint: decoded.payload.stationFingerprint,
          os: process.platform,
          arch: process.arch,
        },
      });
      const evaluation = await engine.evaluate(rawLic);
      out(
        jsonMode,
        { ok: evaluation.valid, evaluation },
        `Status: ${evaluation.status} (${evaluation.reason})`,
      );
      if (!evaluation.valid) process.exit(1);
      break;
    }

    case 'inspect': {
      const arg = args[1];
      if (!arg) fail(jsonMode, 'Provide a token string or file path to inspect');
      let raw = arg;
      try {
        raw = readFileSync(resolve(arg), 'utf8');
      } catch {
        // treat as literal token
      }
      const inspected = inspectAnyToken(raw);
      out(jsonMode, { ok: true, ...inspected }, JSON.stringify(inspected, null, 2));
      break;
    }

    case 'dev-token': {
      const manifestPath = resolve(getArg(args, '--manifest') || './astrake.product.json');
      const manifest = loadManifestFile(manifestPath);
      const kp = generateEd25519KeyPair();
      const ephemeralManifest = { ...manifest, publicKeyHex: kp.publicKeyHex };
      const engine = new LicenseEngine({
        manifest: ephemeralManifest,
        anchorStores: [new MemoryAnchorStore()],
        useOsAnchors: false,
      });
      const { request, token: requestToken } = engine.createLicenseRequest({
        stationId: 'dev-station-01',
        stationName: `${manifest.displayName} Dev Node`,
        appVersion: manifest.minAppVersion,
      });
      const entitlementsRaw = getArg(args, '--entitlements');
      const entitlements = entitlementsRaw
        ? (JSON.parse(entitlementsRaw) as Record<string, unknown>)
        : {};
      const licenseType = (getArg(args, '--type') || 'subscription').toLowerCase() as LicenseType;
      const days = getArg(args, '--days') ? Number(getArg(args, '--days')) : undefined;
      const issued = issueSignedLicense({
        manifest: ephemeralManifest,
        request: request as LicenseRequest,
        licenseType,
        customerName: 'Local Dev Customer',
        entitlements,
        privateKey: kp.privateKey,
        publicKeyHex: kp.publicKeyHex,
        days: licenseType === 'perpetual' ? undefined : (days ?? 30),
      });
      out(
        jsonMode,
        {
          ok: true,
          ephemeralPublicKeyHex: kp.publicKeyHex,
          requestToken: encodeRequestToken(ephemeralManifest, request),
          licenseToken: encodeLicenseToken(ephemeralManifest, issued.signedFile),
          signedFile: issued.signedFile,
        },
        `Dev Public Key Hex: ${kp.publicKeyHex}\nRequest: ${requestToken}\nLicense: ${issued.compactToken}`,
      );
      break;
    }

    case 'doctor': {
      const report = runLicenseDoctor({
        targetDir: getArg(args, '--dir') || process.cwd(),
        manifestPath: getArg(args, '--manifest'),
      });
      out(
        jsonMode,
        report,
        report.checks
          .map((c) => `[${c.ok ? 'OK' : c.severity.toUpperCase()}] ${c.id}: ${c.message}`)
          .join('\n'),
      );
      if (!report.ok) process.exit(1);
      break;
    }

    default:
      fail(jsonMode, `Unknown command "${cmd}"`, 'UNKNOWN_COMMAND');
  }
}

main().catch((err) => {
  const jsonMode = process.argv.includes('--json');
  fail(jsonMode, err instanceof Error ? err.message : String(err));
});
