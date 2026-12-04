import { vi } from 'vitest';

/**
 * Anchors and acknowledgements on a host whose OpenSSL FIPS provider refuses
 * Ed25519 at key LOAD, the simulation `fips-key-load-refusal.test.ts` uses.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
  const refuses = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    if (key instanceof Uint8Array) return key.length === 44 && Buffer.from(key).subarray(0, 12).equals(ED25519_SPKI_PREFIX);
    return key !== null && typeof key === 'object' && (key as { crv?: string }).crv === 'Ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    createPublicKey: (input: unknown) => {
      if (refuses(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported: Failed to read asymmetric key'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { verifyAuditExport } = await import('../audit-export.js');
const { anchorsFipsProperty } = await import('./anchors-fips-property.js');
anchorsFipsProperty(verifyAuditExport);
