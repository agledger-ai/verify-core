import { describe, vi } from 'vitest';

/**
 * A host whose OpenSSL FIPS provider refuses Ed25519 at key LOAD, as
 * `fips-key-load-refusal.test.ts` simulates it: the read log a Server signed
 * under Ed25519 reads as not verified on this host, never as tamper, and a
 * fault that needs no signature to see still fails.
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

const { refusedHostCases } = await import('./read-log-refusal-cases.js');

describe('the read log on a host that refuses Ed25519 at key load', () => {
  refusedHostCases();
});
