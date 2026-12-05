import { describe, it, expect, vi } from 'vitest';

/**
 * A host refusal names the algorithm that was refused, and a cause only when
 * one is known: an active OpenSSL FIPS provider for Ed25519 (it carries no
 * EdDSA). An ES384 or ES256 refusal never names EdDSA or Ed25519, and an
 * Ed25519 refusal on a host with no FIPS provider active claims no FIPS cause.
 */
const host = { refused: new Set<string>(), fips: 0 };

vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const nameOf = (k: import('node:crypto').KeyObject): string | null => {
    if (k.asymmetricKeyType === 'ed25519') return 'Ed25519';
    if (k.asymmetricKeyType === 'ec') return k.asymmetricKeyDetails?.namedCurve === 'secp384r1' ? 'ES384' : 'ES256';
    return null;
  };
  const refuse = (input: unknown): void => {
    const k = input !== null && typeof input === 'object' && !(input instanceof actual.KeyObject) && 'key' in input ? (input as { key: unknown }).key : input;
    if (k instanceof actual.KeyObject && host.refused.has(nameOf(k) ?? '')) {
      throw Object.assign(new Error('operation not supported for this keytype'), { code: 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE' });
    }
  };
  return {
    ...actual,
    default: actual,
    getFips: () => host.fips,
    createPublicKey: (input: unknown) => {
      // An EC key loads and is refused when computed under; an Ed25519 key is refused at load, as a FIPS provider does.
      const k = (actual.createPublicKey as (...a: unknown[]) => import('node:crypto').KeyObject)(input);
      if (nameOf(k) === 'Ed25519') refuse(k);
      return k;
    },
    verify: (algorithm: unknown, data: unknown, key: unknown, signature: unknown) => {
      refuse(key);
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const { suggestion } = await import('../failures.js');
const { hostRefusalCause } = await import('../primitives.js');
const { makeKey } = await import('./key-statements-helpers.js');

type Alg = Parameters<typeof makeKey>[0];

/** A fresh module graph per host: whether the host computes an algorithm is read once and kept. */
async function refusal(alg: Alg, fips: number): Promise<{ texts: string[]; verdict: string | null }> {
  vi.resetModules();
  const { batched, pins } = await import('./batched-fixtures.js');
  const key = makeKey(alg);
  host.refused = new Set([alg as string]);
  host.fips = fips;
  const { verifyAuditExport } = await import('../audit-export.js');
  try {
    const b = batched(key);
    const r = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    const texts = [r.brokenAt?.detail ?? '', ...r.entries.map((e) => e.detail ?? ''), ...r.entries.map((e) => (e.code !== undefined ? suggestion(e.code as never) : ''))];
    return { texts: texts.filter((t) => t !== ''), verdict: r.verdict };
  } finally {
    host.refused = new Set();
    host.fips = 0;
  }
}

describe('a host refusal names only the algorithm refused', () => {
  for (const alg of ['ES384', 'ES256'] as const) {
    for (const fips of [0, 1]) {
      it(`${alg} refused, FIPS ${fips ? 'active' : 'not active'}: no line names EdDSA or Ed25519`, async () => {
        const { texts, verdict } = await refusal(alg, fips);
        expect(verdict, texts.join('\n')).toBe('unverifiable');
        expect(texts.join('\n')).toMatch(new RegExp(alg));
        for (const t of texts) expect(t).not.toMatch(/EdDSA|Ed25519/);
      });
    }
  }

  it('Ed25519 refused with no FIPS provider active claims no FIPS cause', async () => {
    const { texts, verdict } = await refusal('Ed25519', 0);
    expect(verdict).toBe('unverifiable');
    for (const t of texts) expect(t).not.toMatch(/FIPS|EdDSA/);
  });

  it('Ed25519 refused with the FIPS provider active names that cause', async () => {
    const { texts } = await refusal('Ed25519', 1);
    expect(texts.join('\n')).toMatch(/OpenSSL FIPS provider is active, and it carries no EdDSA/);
  });

  it('the suggestion names no algorithm and no cause', () => {
    expect(suggestion('CHAIN_UNSUPPORTED_ALGORITHM')).not.toMatch(/EdDSA|Ed25519|FIPS|ES256|ES384/);
  });

  it('hostRefusalCause: a cause only when it is known', () => {
    host.fips = 0;
    expect(hostRefusalCause('Ed25519')).toBeNull();
    expect(hostRefusalCause('ES384')).toBeNull();
    expect(hostRefusalCause('ES256')).toBeNull();
    host.fips = 1;
    expect(hostRefusalCause('Ed25519')).toBe('the OpenSSL FIPS provider is active, and it carries no EdDSA');
    expect(hostRefusalCause('ES384')).toBeNull();
    expect(hostRefusalCause('ML-DSA-87')).toBe('the OpenSSL FIPS provider active on this host did not compute it');
    host.fips = 0;
  });
});
