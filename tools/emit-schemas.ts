import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { ProductLicenseManifestSchema } from '../packages/licensing/src/manifest';

const ROOT = resolve(import.meta.dir, '..');
const SCHEMAS_DIR = join(ROOT, 'packages', 'licensing', 'schemas');

const SignedLicenseJsonSchema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'https://astrake.com/schemas/signed-license.schema.json',
  title: 'Astrake Signed License Envelope',
  type: 'object',
  required: ['formatVersion', 'productCode', 'payload', 'signature'],
  properties: {
    formatVersion: { const: 1 },
    productCode: { type: 'string', pattern: '^[a-z0-9][a-z0-9_-]{1,31}$' },
    signature: { type: 'string', minLength: 64 },
    payload: {
      type: 'object',
      required: [
        'productCode',
        'licenseId',
        'licenseType',
        'customerName',
        'orgHash',
        'stationFingerprint',
        'osIdHash',
        'boardHash',
        'issuedAt',
        'notBefore',
        'expiresAt',
        'minAppVersion',
        'entitlements',
      ],
      properties: {
        productCode: { type: 'string' },
        licenseId: { type: 'string' },
        licenseType: { enum: ['trial', 'subscription', 'perpetual'] },
        customerName: { type: 'string' },
        orgHash: { type: 'string', pattern: '^[0-9a-f]{64}$' },
        stationFingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
        osIdHash: { type: 'string', pattern: '^[0-9a-f]{64}$' },
        boardHash: { type: ['string', 'null'] },
        issuedAt: { type: 'string', format: 'date-time' },
        notBefore: { type: 'string', format: 'date-time' },
        expiresAt: { type: ['string', 'null'] },
        minAppVersion: { type: 'string' },
        entitlements: { type: 'object' },
      },
    },
  },
};

function main(): void {
  mkdirSync(SCHEMAS_DIR, { recursive: true });
  const manifestSchema = z.toJSONSchema(ProductLicenseManifestSchema);
  writeFileSync(
    join(SCHEMAS_DIR, 'product-license.schema.json'),
    `${JSON.stringify(manifestSchema, null, 2)}\n`,
    'utf8',
  );
  writeFileSync(
    join(SCHEMAS_DIR, 'signed-license.schema.json'),
    `${JSON.stringify(SignedLicenseJsonSchema, null, 2)}\n`,
    'utf8',
  );
  console.log(`Emitted licensing JSON schemas into ${SCHEMAS_DIR}`);
}

main();
