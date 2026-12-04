import { describe, it, expect, vi } from 'vitest';

/**
 * The `unverifiable` verdict: a result whose only failures are signatures this
 * host or build could not compute. Simulated the way fips-runtime.test.ts
 * does it: an active OpenSSL FIPS provider, so EdDSA verify() throws and
 * everything else is real.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const isEd25519 = (key: unknown): boolean => {
    const candidate = key !== null && typeof key === 'object' && 'key' in key ? (key as { key: unknown }).key : key;
    return candidate !== null && typeof candidate === 'object'
      && (candidate as { asymmetricKeyType?: string }).asymmetricKeyType === 'ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    verify: (algorithm: unknown, data: unknown, key: unknown, signature: unknown) => {
      if (isEd25519(key)) {
        const err: Error & { code?: string } = new Error('error:03000096:digital envelope routines::operation not supported for this keytype');
        err.code = 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE';
        throw err;
      }
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const { verifyAuditExport } = await import('../audit-export.js');
const { isUnverifiable, unverifiableVerdict, verdictOf, sealedVerdict } = await import('../key-statements.js');
const { unverifiableDetail } = await import('../primitives.js');
const { load, resignedUnder, ed25519HistoryEs384Successor } = await import('./export-fixtures.js');
const { generateKeyPairSync } = await import('node:crypto');
const { makeKey } = await import('./key-statements-helpers.js');
type VerifyExportResult = import('../audit-export.js').VerifyExportResult;

const codesOf = (r: VerifyExportResult): string[] => [
  ...r.entries.flatMap((e) => (e.code !== undefined ? [e.code] : [])),
  ...r.keyTrust.findings.map((f) => f.code),
];

/** A real SPKI DER public key, base64, of a type this build does not verify. */
const foreignKey = (type: 'x25519' | 'rsa'): string =>
  (type === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('x25519'))
    .publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

/** Every embedded key of an export replaced by `spki`, under the same ids. */
function swapEmbeddedKeys(exp: ReturnType<typeof load>, spki: string): void {
  const m = exp.exportMetadata as Record<string, unknown>;
  const keys = m.signingPublicKeys as Record<string, string>;
  for (const kid of Object.keys(keys)) keys[kid] = spki;
  if (typeof m.signingPublicKey === 'string') m.signingPublicKey = spki;
}

describe('isUnverifiable and unverifiableVerdict', () => {
  const U = 'CHAIN_UNSUPPORTED_ALGORITHM';
  const host = [{ algorithm: 'Ed25519', cause: 'host' as const }];
  it('holds only for an invalid result whose every failure is CHAIN_UNSUPPORTED_ALGORITHM under algorithms this host refused', () => {
    expect(isUnverifiable({ valid: false, failureCodes: [U, U], algorithms: host })).toBe(true);
    expect(isUnverifiable({ valid: false, failureCodes: [U, 'CHAIN_HASH_MISMATCH'], algorithms: host })).toBe(false);
    expect(isUnverifiable({ valid: false, failureCodes: [U, 'KEY_STATEMENT_INVALID'], algorithms: host })).toBe(false);
    expect(isUnverifiable({ valid: false, failureCodes: [], algorithms: host })).toBe(false);
    expect(isUnverifiable({ valid: true, failureCodes: [U], algorithms: host })).toBe(false);
  });

  it('does not hold when any algorithm behind it is one this build cannot compute, or when none is named', () => {
    expect(isUnverifiable({ valid: false, failureCodes: [U], algorithms: [{ algorithm: null, cause: 'build' }] })).toBe(false);
    expect(isUnverifiable({ valid: false, failureCodes: [U], algorithms: [{ algorithm: 'ES512', cause: 'build' }] })).toBe(false);
    expect(isUnverifiable({ valid: false, failureCodes: [U], algorithms: [...host, { algorithm: null, cause: 'build' }] })).toBe(false);
    expect(isUnverifiable({ valid: false, failureCodes: [U], algorithms: [] })).toBe(false);
  });

  it('takes precedence over the unanchored readings, and does not run them when it holds', () => {
    const otherwise = vi.fn(() => 'unanchored' as const);
    expect(unverifiableVerdict({ valid: false, failureCodes: [U], algorithms: host }, otherwise)).toBe('unverifiable');
    expect(otherwise).not.toHaveBeenCalled();
    expect(unverifiableVerdict({ valid: false, failureCodes: ['CHAIN_SIGNING_KEY_UNANCHORED'], algorithms: host }, otherwise)).toBe('unanchored');
    expect(unverifiableVerdict({ valid: false, failureCodes: [U], algorithms: [{ algorithm: null, cause: 'build' }] }, () => 'failed')).toBe('failed');
  });
});

describe('verifyAuditExport on a host whose runtime refuses Ed25519', () => {
  it('an untouched Ed25519 export, unpinned, is unverifiable: not valid, every failure listed, none of them tamper', () => {
    const r = verifyAuditExport(load('valid.json'));
    expect(r.valid).toBe(false);
    expect(r.verdict).toBe('unverifiable');
    expect(r.brokenAt?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(r.entries.every((e) => e.code === 'CHAIN_UNSUPPORTED_ALGORITHM')).toBe(true);
    expect(r.verifiedEntries).toBe(0);
    expect(r.uncomputable.algorithms).toEqual([{ algorithm: 'Ed25519', cause: 'host' }]);
    expect(r.uncomputable.count).toBe(r.totalEntries);
  });

  it('pinned on its own Ed25519 vault key, it is unverifiable too', () => {
    const exp = load('valid.json');
    const r = verifyAuditExport(exp, { trustAnchors: [exp.exportMetadata.anchoredFrom as string] });
    expect(r.valid).toBe(false);
    expect(r.verdict).toBe('unverifiable');
    expect(r.keyTrust.findings).toEqual([]);
  });

  it('Ed25519 history under an ES384 pin is unverifiable, where the pinned rules alone read failed', () => {
    const { exp, pin, ed25519 } = ed25519HistoryEs384Successor();
    const r = verifyAuditExport(exp, { trustAnchors: [pin] });
    expect(r.valid).toBe(false);
    expect(r.verdict).toBe('unverifiable');
    // The walk leaves the Ed25519 key undecided and finds nothing wrong with
    // the statements; its entries could not be computed.
    expect(r.keyTrust.undecidedKeyIds).toEqual([ed25519.kid]);
    expect(r.keyTrust.findings).toEqual([]);
    expect(r.keyTrust.successorPins).toEqual([]);
    expect(r.entries.every((e) => e.code === 'CHAIN_UNSUPPORTED_ALGORITHM')).toBe(true);
    expect(r.uncomputable).toEqual({ count: r.totalEntries, algorithms: [{ algorithm: 'Ed25519', cause: 'host' }] });
    // Without the could-not-compute rule: no anchored signature, the pin is
    // met (the ES384 key is anchored), no successor pins, so `failed`.
    expect(r.keyTrust.status).toBe('no_anchored_signature');
    expect(sealedVerdict(verdictOf(r), r.historySeal)).toBe('failed');
  });

  it('a real hash mismatch beside the could-not-compute failures is failed', () => {
    const exp = load('valid.json');
    exp.entries[1]!.integrity.payloadHash = 'ab'.repeat(32);
    const r = verifyAuditExport(exp);
    expect(codesOf(r)).toContain('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(codesOf(r).some((c) => c !== 'CHAIN_UNSUPPORTED_ALGORITHM')).toBe(true);
    expect(r.verdict).toBe('failed');
  });

  it('a signature that was checked and did not verify, beside the could-not-compute failures, is failed', () => {
    const ed25519 = makeKey('Ed25519');
    const es384 = makeKey('ES384');
    const exp = resignedUnder((i) => (i === 2 ? es384 : ed25519));
    const m = exp.exportMetadata;
    delete m.checkpointEvidence;
    delete m.signingKeyWindows;
    delete m.signingKeyStatements;
    // The ES384 entry's key is swapped for another ES384 key filed under its id:
    // its signature is computed here, and fails.
    m.signingPublicKeys = { [ed25519.kid]: ed25519.publicKey, [es384.kid]: makeKey('ES384').publicKey };
    const r = verifyAuditExport(exp);
    expect(r.entries[2]).toMatchObject({ code: 'CHAIN_SIGNATURE_INVALID', signature: 'invalid' });
    expect(r.entries[0]?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(r.verdict).toBe('failed');
  });

  it('the same mixed export with the ES384 signature intact is unverifiable', () => {
    const ed25519 = makeKey('Ed25519');
    const es384 = makeKey('ES384');
    const exp = resignedUnder((i) => (i === 2 ? es384 : ed25519));
    const m = exp.exportMetadata;
    delete m.checkpointEvidence;
    delete m.signingKeyWindows;
    delete m.signingKeyStatements;
    m.signingPublicKeys = { [ed25519.kid]: ed25519.publicKey, [es384.kid]: es384.publicKey };
    const r = verifyAuditExport(exp);
    expect(r.entries[2]).toMatchObject({ valid: true, signature: 'ok' });
    expect(r.verifiedEntries).toBe(1);
    expect(r.verdict).toBe('unverifiable');
    expect(r.uncomputable).toEqual({ count: 2, algorithms: [{ algorithm: 'Ed25519', cause: 'host' }] });
  });
});

describe('verifyAuditExport over a key this build cannot compute', () => {
  it('an ES512 export is failed, with uncomputable naming the build as the cause', () => {
    const es512 = makeKey('ES512');
    const exp = resignedUnder(es512);
    const m = exp.exportMetadata;
    delete m.checkpointEvidence;
    delete m.signingKeyWindows;
    delete m.signingKeyStatements;
    m.signingPublicKeys = { [es512.kid]: es512.publicKey };
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(false);
    expect(r.verdict).toBe('failed');
    expect(r.uncomputable).toEqual({ count: 3, algorithms: [{ algorithm: 'ES512', cause: 'build' }] });
    expect(r.brokenAt?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(r.brokenAt?.detail).toMatch(/[Uu]pgrade/);
  });

  for (const type of ['x25519', 'rsa'] as const) {
    it(`an untampered export whose keys are ${type} keys is failed`, () => {
      const exp = load('valid.json');
      swapEmbeddedKeys(exp, foreignKey(type));
      const r = verifyAuditExport(exp);
      expect(r.verdict).toBe('failed');
      expect(r.uncomputable.algorithms).toEqual([{ algorithm: null, cause: 'build' }]);
    });
  }

  it('Ed25519 entries this host refused beside one entry under an unrecognized key type are failed', () => {
    const ed25519 = makeKey('Ed25519');
    const other = makeKey('ES384');
    const exp = resignedUnder((i) => (i === 2 ? other : ed25519));
    const m = exp.exportMetadata;
    delete m.checkpointEvidence;
    delete m.signingKeyWindows;
    delete m.signingKeyStatements;
    m.signingPublicKeys = { [ed25519.kid]: ed25519.publicKey, [other.kid]: foreignKey('x25519') };
    const r = verifyAuditExport(exp);
    expect(r.entries.every((e) => e.code === 'CHAIN_UNSUPPORTED_ALGORITHM')).toBe(true);
    expect(r.uncomputable.algorithms).toEqual(expect.arrayContaining([{ algorithm: 'Ed25519', cause: 'host' }, { algorithm: null, cause: 'build' }]));
    expect(r.verdict).toBe('failed');
  });
});

describe('unverifiableDetail', () => {
  it('says what happened, that nothing was found wrong or verified, that it is neither tamper nor a pass, and what to do', () => {
    const detail = unverifiableDetail({ count: 495, algorithms: [{ algorithm: 'Ed25519', cause: 'host' }] });
    expect(detail).toMatch(/^495 signature checks under Ed25519 could not be computed on this host\./);
    expect(detail).toMatch(/HOST RUNTIME refused to compute it because the OpenSSL FIPS provider is active/);
    expect(detail).toMatch(/Nothing was found wrong and nothing was verified/);
    expect(detail).toMatch(/NOT tamper evidence, and it is not a pass/);
    expect(detail).toMatch(/Re-run the verification on a host whose runtime computes Ed25519/);
    expect(detail).not.toMatch(/Upgrade the verifier/);
  });

  it('names both causes and both remedies when both apply, and a generic remedy when no algorithm is known', () => {
    const both = unverifiableDetail({ count: 2, algorithms: [{ algorithm: 'ML-DSA-65', cause: 'host' }, { algorithm: null, cause: 'build' }] });
    expect(both).toMatch(/under ML-DSA-65 and an algorithm this build does not recognize could not be computed on this host or by this verifier build/);
    expect(both).toMatch(/upgrade Node\.js/);
    expect(both).toMatch(/Upgrade the verifier/);
    const one = unverifiableDetail({ count: 1, algorithms: [] });
    expect(one).toMatch(/^1 signature check could not be computed/);
    expect(one).toMatch(/upgrade the verifier or Node\.js/);
  });
});
