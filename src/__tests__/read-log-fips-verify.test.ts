import { describe, vi } from 'vitest';

/**
 * A host whose OpenSSL FIPS provider loads an Ed25519 key and refuses it at
 * verify(), as `fips-runtime.test.ts` simulates it: the read log a Server
 * signed under Ed25519 reads as not verified on this host, never as tamper,
 * and a fault that needs no signature to see still fails.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const isEd25519 = (key: unknown): boolean => {
    const candidate = key !== null && typeof key === 'object' && 'key' in key ? (key as { key: unknown }).key : key;
    return candidate !== null && typeof candidate === 'object' && (candidate as { asymmetricKeyType?: string }).asymmetricKeyType === 'ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    verify: (algorithm: unknown, data: unknown, key: unknown, signature: unknown) => {
      if (isEd25519(key)) {
        throw Object.assign(new Error('error:03000096:digital envelope routines::operation not supported for this keytype'), { code: 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE' });
      }
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const { refusedHostCases } = await import('./read-log-refusal-cases.js');

describe('the read log on a host that refuses Ed25519 at verify()', () => {
  refusedHostCases();
});
