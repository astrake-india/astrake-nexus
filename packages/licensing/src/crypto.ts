import crypto from 'node:crypto';
import { canonicalizeJson } from './canonical';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export interface GeneratedEd25519KeyPair {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  privateKeyPem: string;
  publicKeyHex: string;
  publicKeyBase64: string;
  rawPublicKey: Buffer;
}

export function generateEd25519KeyPair(): GeneratedEd25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const rawPublicKey = spkiDer.subarray(spkiDer.length - 32);
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  return {
    privateKey,
    publicKey,
    privateKeyPem,
    publicKeyHex: rawPublicKey.toString('hex').toLowerCase(),
    publicKeyBase64: rawPublicKey.toString('base64'),
    rawPublicKey,
  };
}

export function createEd25519PublicKeyFromHex(publicKeyHex: string): crypto.KeyObject {
  const clean = publicKeyHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('Ed25519 publicKeyHex must be a 64-character hex string.');
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(clean, 'hex')]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function deriveEd25519PublicKeyHex(privateKey: crypto.KeyObject): string {
  const pub = crypto.createPublicKey(privateKey);
  const spki = pub.export({ type: 'spki', format: 'der' }) as Buffer;
  return spki.subarray(spki.length - 32).toString('hex').toLowerCase();
}

export function buildDomainSigningMessage(domainPrefix: string, payload: unknown): Buffer {
  const prefix = domainPrefix.endsWith(':') ? domainPrefix : `${domainPrefix}:`;
  return Buffer.from(`${prefix}${canonicalizeJson(payload)}`, 'utf8');
}

export function signCanonicalPayload(
  domainPrefix: string,
  payload: unknown,
  privateKey: crypto.KeyObject,
): string {
  const msg = buildDomainSigningMessage(domainPrefix, payload);
  return crypto.sign(null, msg, privateKey).toString('base64');
}

export function verifyCanonicalPayload(
  domainPrefix: string,
  payload: unknown,
  signatureBase64: string,
  publicKeyHex: string,
): boolean {
  try {
    const cleanHex = publicKeyHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanHex) || cleanHex === '0'.repeat(64)) {
      return false;
    }
    const pubKey = createEd25519PublicKeyFromHex(cleanHex);
    const sig = Buffer.from(signatureBase64.trim(), 'base64');
    if (sig.length !== 64) return false;
    const msg = buildDomainSigningMessage(domainPrefix, payload);
    return crypto.verify(null, msg, pubKey, sig);
  } catch {
    return false;
  }
}
