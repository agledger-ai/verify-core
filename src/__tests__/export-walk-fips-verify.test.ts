import { describe, expect, it, vi } from 'vitest';

/**
 * A host whose OpenSSL FIPS provider loads an Ed25519 key and refuses it at
 * verify(), as `fips-runtime.test.ts` simulates it: a bulk walk of
 * Server-signed Ed25519 entries reads as not verified on this host, never as
 * tamper.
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

const { verifyBulkExport } = await import('../bulk-export.js');
const { ed25519BulkPage, ed25519Pin } = await import('./bulk-fixtures.js');

describe('a bulk walk on a host that refuses Ed25519 at verify()', () => {
  it('reads unverifiable under the pin and without it, counting every entry it could not compute', () => {
    for (const options of [{ trustAnchors: [ed25519Pin()] }, {}]) {
      const r = verifyBulkExport(ed25519BulkPage(), options);
      expect(r.verdict).toBe('unverifiable');
      expect(r.chains.every((c) => c.result.verdict === 'unverifiable')).toBe(true);
      expect(r.uncomputable.count).toBeGreaterThanOrEqual(5);
    }
  });

  it('still fails a link it can compute', () => {
    const page = ed25519BulkPage();
    page.data[2]!.previousHash = '00'.repeat(32);
    const r = verifyBulkExport(page, { trustAnchors: [ed25519Pin()] });
    expect(r.verdict).toBe('failed');
  });
});
