import { z } from 'zod';

export const EntitlementOptionSchema = z.union([
  z.string().min(1),
  z.object({
    value: z.string().min(1),
    label: z.string().min(1),
    description: z.string().optional(),
  }),
]);

export type EntitlementOption = z.infer<typeof EntitlementOptionSchema>;

export const EntitlementFieldSchema = z.object({
  key: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/),
  label: z.string().min(1).max(120),
  type: z.enum(['integer', 'string', 'boolean', 'enum', 'multi-select']),
  description: z.string().max(400).optional(),
  required: z.boolean().default(true),
  min: z.number().optional(),
  max: z.number().optional(),
  options: z.array(EntitlementOptionSchema).optional(),
  defaultValue: z
    .union([z.number(), z.string(), z.boolean(), z.array(z.string())])
    .optional(),
});

export type EntitlementField = z.infer<typeof EntitlementFieldSchema>;

export const ProductLicenseManifestSchema = z.object({
  formatVersion: z.literal(1).default(1),
  productCode: z.string().regex(/^[a-z0-9][a-z0-9_-]{1,31}$/),
  displayName: z.string().min(2).max(120),
  domainPrefix: z.string().min(8).max(96),
  requestPrefix: z.string().regex(/^[A-Z0-9]{3,16}$/),
  licensePrefix: z.string().regex(/^[A-Z0-9]{3,16}$/),
  fileExtension: z.string().regex(/^\.[a-z0-9]{2,16}$/),
  requestExtension: z.string().regex(/^\.[a-z0-9]{2,16}$/).optional(),
  clientCodePrefix: z.string().regex(/^[A-Z0-9]{2,12}$/),
  clientTypes: z
    .array(z.string().regex(/^[A-Z0-9_]{2,32}$/))
    .min(1)
    .default(['COMMERCIAL', 'OTHER']),
  publicKeyHex: z.string().regex(/^[0-9a-fA-F]{64}$/),
  legacyPublicKeysHex: z.array(z.string().regex(/^[0-9a-fA-F]{64}$/)).optional(),
  maxTrialDays: z.number().int().min(1).max(90).default(15),
  clockToleranceSecs: z.number().int().min(60).max(86400).default(3600),
  subscriptionGraceDays: z.number().int().min(0).max(90).default(0),
  postGraceMode: z.enum(['block', 'read_only']).default('block'),
  minAppVersion: z.string().min(1).default('0.1.0'),
  capacityUnitLabel: z.string().min(1).max(80).optional(),
  capacityEntitlementKey: z.string().min(1).max(64).optional(),
  updateChannelBaseUrl: z.string().url().optional(),
  entitlementSchema: z.array(EntitlementFieldSchema).default([]),
});

export type ProductLicenseManifestInput = z.input<typeof ProductLicenseManifestSchema>;
export type ProductLicenseManifest = z.output<typeof ProductLicenseManifestSchema>;

export function defineProductLicenseManifest(
  input: ProductLicenseManifestInput,
): ProductLicenseManifest {
  const parsed = ProductLicenseManifestSchema.parse(input);
  const legacyPublicKeysHex =
    parsed.legacyPublicKeysHex !== undefined
      ? Array.from(new Set(parsed.legacyPublicKeysHex.map((k) => k.toLowerCase())))
      : undefined;
  return {
    ...parsed,
    publicKeyHex: parsed.publicKeyHex.toLowerCase(),
    ...(legacyPublicKeysHex !== undefined ? { legacyPublicKeysHex } : {}),
    domainPrefix: parsed.domainPrefix.endsWith(':')
      ? parsed.domainPrefix
      : `${parsed.domainPrefix}:`,
    requestExtension: parsed.requestExtension || `.${parsed.productCode}req`,
  };
}

export function normalizeOptionValues(options?: EntitlementOption[]): string[] {
  if (!options) return [];
  return options.map((opt) => (typeof opt === 'string' ? opt : opt.value));
}

/**
 * Builds a strict Zod schema that validates product-specific `entitlements` objects
 * directly from a declarative `ProductLicenseManifest`.
 */
export function buildEntitlementValidator(
  manifest: ProductLicenseManifest,
): z.ZodObject<Record<string, z.ZodTypeAny>> {
  const shape: Record<string, z.ZodTypeAny> = {};

  for (const field of manifest.entitlementSchema) {
    let schema: z.ZodTypeAny;
    switch (field.type) {
      case 'integer': {
        let num = z.number().int();
        if (field.min !== undefined) num = num.min(field.min);
        if (field.max !== undefined) num = num.max(field.max);
        schema = num;
        break;
      }
      case 'string': {
        let str = z.string();
        if (field.min !== undefined) str = str.min(field.min);
        if (field.max !== undefined) str = str.max(field.max);
        schema = str;
        break;
      }
      case 'boolean': {
        schema = z.boolean();
        break;
      }
      case 'enum': {
        const values = normalizeOptionValues(field.options);
        if (values.length === 0) {
          throw new Error(`Entitlement field "${field.key}" (enum) requires at least one option.`);
        }
        schema = z.enum(values as [string, ...string[]]);
        break;
      }
      case 'multi-select': {
        const values = normalizeOptionValues(field.options);
        if (values.length === 0) {
          throw new Error(
            `Entitlement field "${field.key}" (multi-select) requires at least one option.`,
          );
        }
        let arr = z.array(z.enum(values as [string, ...string[]]));
        if (field.min !== undefined) arr = arr.min(field.min);
        if (field.max !== undefined) arr = arr.max(field.max);
        schema = arr;
        break;
      }
    }

    if (!field.required) {
      schema = schema.optional();
    }
    shape[field.key] = schema;
  }

  return z.object(shape).strict();
}

export function validateEntitlementsForManifest(
  manifest: ProductLicenseManifest,
  rawEntitlements: unknown,
): Record<string, unknown> {
  const validator = buildEntitlementValidator(manifest);
  const input =
    rawEntitlements && typeof rawEntitlements === 'object' && !Array.isArray(rawEntitlements)
      ? (rawEntitlements as Record<string, unknown>)
      : {};
  const withDefaults: Record<string, unknown> = { ...input };
  for (const field of manifest.entitlementSchema) {
    if (withDefaults[field.key] === undefined && field.defaultValue !== undefined) {
      withDefaults[field.key] = field.defaultValue;
    }
  }
  return validator.parse(withDefaults);
}

export function extractCapacityUnits(
  manifest: ProductLicenseManifest,
  entitlements: Record<string, unknown>,
): number | null {
  if (!manifest.capacityEntitlementKey) return null;
  const val = entitlements[manifest.capacityEntitlementKey];
  if (typeof val === 'number' && Number.isInteger(val) && val >= 0) {
    return val;
  }
  return null;
}
