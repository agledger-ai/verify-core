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

// Counts the counterfactual reruns, so a test can show one ran.
const reruns = vi.hoisted(() => ({ count: 0 }));
vi.mock('../primitives.js', async () => {
  const actual = await vi.importActual<typeof import('../primitives.js')>('../primitives.js');
  return {
    ...actual,
    verifyAsIfHostComputed: <T>(run: () => T, options?: { statements: boolean }): T => {
      reruns.count++;
      return actual.verifyAsIfHostComputed(run, options);
    },
  };
});

const { verifyAuditExport } = await import('../audit-export.js');
const { isUnverifiable, unverifiableVerdict, verdictOf, sealedVerdict } = await import('../key-statements.js');
const { unverifiableDetail, uncomputableNote, verifyAsIfHostComputed, isVerifyingAsIfHostComputed, runtimeCanCompute, algorithmByName, uncomputableAlgorithm } = await import('../primitives.js');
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
  const host = { count: 2, algorithms: [{ algorithm: 'Ed25519', cause: 'host' as const }] };
  it('holds only for an invalid result with a host-refused check that would be valid had those checks verified', () => {
    expect(isUnverifiable({ valid: false, uncomputable: host, passesIfComputed: () => true })).toBe(true);
    expect(isUnverifiable({ valid: false, uncomputable: host, passesIfComputed: () => false })).toBe(false);
    expect(isUnverifiable({ valid: true, uncomputable: host, passesIfComputed: () => true })).toBe(false);
  });

  it('never runs the rerun without a check this host refused under an algorithm this build supports', () => {
    const rerun = vi.fn(() => true);
    expect(isUnverifiable({ valid: false, uncomputable: { count: 0, algorithms: host.algorithms }, passesIfComputed: rerun })).toBe(false);
    expect(isUnverifiable({ valid: false, uncomputable: { count: 3, algorithms: [{ algorithm: null, cause: 'build' }] }, passesIfComputed: rerun })).toBe(false);
    expect(isUnverifiable({ valid: false, uncomputable: { count: 3, algorithms: [{ algorithm: 'ES512', cause: 'build' }] }, passesIfComputed: rerun })).toBe(false);
    expect(isUnverifiable({ valid: false, uncomputable: { count: 3, algorithms: [] }, passesIfComputed: rerun })).toBe(false);
    expect(rerun).not.toHaveBeenCalled();
  });

  it('takes precedence over the unanchored readings, and does not run them when it holds', () => {
    const otherwise = vi.fn(() => 'unanchored' as const);
    expect(unverifiableVerdict({ valid: false, uncomputable: host, passesIfComputed: () => true }, otherwise)).toBe('unverifiable');
    expect(otherwise).not.toHaveBeenCalled();
    expect(unverifiableVerdict({ valid: false, uncomputable: host, passesIfComputed: () => false }, otherwise)).toBe('unanchored');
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

  it('Ed25519 history under the ES384 pin alone is failed: the pin is one this host computes, and the Ed25519 key is reached only through the Ed25519 half of the succession', () => {
    const { exp, pin, ed25519 } = ed25519HistoryEs384Successor();
    const r = verifyAuditExport(exp, { trustAnchors: [pin] });
    expect(r.valid).toBe(false);
    // The rerun assumes no key statement under a pin this host computes, so
    // the Ed25519 key stays undecided there and its entries are not excused.
    // Every failure is a could-not-compute: the one path where a failed
    // result names no other cause.
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    // The walk leaves the Ed25519 key undecided and finds nothing wrong with
    // the statements; its entries could not be computed.
    expect(r.keyTrust.undecidedKeyIds).toEqual([ed25519.kid]);
    expect(r.keyTrust.findings).toEqual([]);
    expect(r.keyTrust.successorPins).toEqual([]);
    expect(r.entries.every((e) => e.code === 'CHAIN_UNSUPPORTED_ALGORITHM')).toBe(true);
    // Each entry, and each half of a key statement Ed25519 signed.
    expect(r.uncomputable).toEqual({ count: r.totalEntries + 2, algorithms: [{ algorithm: 'Ed25519', cause: 'host' }], consequences: [] });
    expect(r.keyTrust.status).toBe('no_anchored_signature');
    expect(sealedVerdict(verdictOf(r), r.historySeal)).toBe('failed');
  });

  describe('a Server that moved from Ed25519 to ES384, under every pin', () => {
    const RETIRED = '2026-12-04T00:00:00.000000Z';
    const shapes = {
      'Ed25519 history with a closure': () => ed25519HistoryEs384Successor({ retiredAt: RETIRED }),
      'ES384 entries after the Ed25519 key retired': () => ed25519HistoryEs384Successor({ retiredAt: '2026-09-03T00:00:00.000000Z', entriesUnder: 'ES384' }),
    };
    for (const [shape, build] of Object.entries(shapes)) {
      it(`${shape}: the Ed25519 pin alone, whose own statements this host refused, is unverifiable`, () => {
        const f = build();
        const before = reruns.count;
        const r = verifyAuditExport(f.exp, { trustAnchors: [f.edPin] });
        expect(reruns.count).toBe(before + 1);
        expect(r.valid).toBe(false);
        // Findings follow from the refused statements, and the result says so.
        expect(r.keyTrust.findings.map((x) => x.code)).toContain('KEY_CLOSURE_INVALID');
        expect(r.uncomputable.consequences).toContain('KEY_CLOSURE_INVALID');
        expect(r.verdict).toBe('unverifiable');
        // No pin this host computes: every key statement was assumed, so the
        // result claims nothing about what it would have found.
        expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: ['Ed25519'] });
        const detail = unverifiableDetail(r.uncomputable);
        expect(detail).toMatch(/The trust anchor given is an Ed25519 key, which this host cannot use/);
        expect(detail).toMatch(/The other findings listed \(.*KEY_CLOSURE_INVALID.*\) rest on key statements this host could not check\./);
        expect(detail).toMatch(/pin the Server's current key of an algorithm this host computes \(confirm it with the Server's operator\), or re-run the verification on a host whose runtime computes Ed25519/);
        expect(detail).toMatch(/Nothing was verified: the record is neither verified nor refuted, and this is not a pass\./);
        expect(detail).not.toMatch(/Nothing was found wrong|with them verified, nothing fails|not evidence of tampering|NOT tamper evidence/);
      });

      it(`${shape}: unpinned, is unverifiable with every key statement assumed, and says no pin this host can use was given`, () => {
        const f = build();
        const r = verifyAuditExport(f.exp);
        expect(r.verdict).toBe(shape.startsWith('ES384') ? 'unanchored' : 'unverifiable');
        if (r.verdict !== 'unverifiable') return;
        expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: [] });
        const detail = unverifiableDetail(r.uncomputable);
        expect(detail).toMatch(/No trust anchor this host can use was given/);
        expect(detail).toMatch(/pin the Server's current key of an algorithm this host computes/);
        expect(detail).not.toMatch(/Nothing was found wrong|with them verified, nothing fails|NOT tamper evidence/);
      });

      it(`${shape}: both pins (one this host computes) assume only data signatures`, () => {
        const f = build();
        const r = verifyAuditExport(f.exp, { trustAnchors: [f.pin, f.edPin] });
        if (shape.startsWith('ES384')) {
          expect(r.verdict).toBe('trusted');
          return;
        }
        expect(r.verdict).toBe('unverifiable');
        expect(r.uncomputable.assumed).toBe('data');
        expect(r.uncomputable.consequences).toEqual([]);
        expect(unverifiableDetail(r.uncomputable)).toMatch(/Every key was trusted through signatures this host computed; only signatures over data were left unchecked\./);
      });

      it(`${shape}: the ES384 pin alone, one this host computes`, () => {
        const f = build();
        expect(verifyAuditExport(f.exp, { trustAnchors: [f.pin] }).verdict).toBe(shape.startsWith('ES384') ? 'trusted' : 'failed');
      });

      it(`${shape}: an altered entry hash beside them, under the Ed25519 pin, is failed`, () => {
        const f = build();
        f.exp.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
        const r = verifyAuditExport(f.exp, { trustAnchors: [f.edPin] });
        expect(r.verdict).toBe('failed');
        expect(r.uncomputable.consequences).toEqual([]);
      });

      it(`${shape}: the key the entries are signed under swapped for one this build cannot compute, under the Ed25519 pin, is failed`, () => {
        const f = build();
        const signer = shape.startsWith('ES384') ? f.es384 : f.ed25519;
        (f.exp.exportMetadata.signingPublicKeys as Record<string, string>)[signer.kid] = foreignKey('x25519');
        expect(verifyAuditExport(f.exp, { trustAnchors: [f.edPin] }).verdict).toBe('failed');
      });
    }
  });

  it('a failed result names the first break that is not a could-not-compute, and keeps counting those', () => {
    const exp = load('valid.json');
    exp.entries[2]!.integrity.payloadHash = 'ab'.repeat(32);
    const r = verifyAuditExport(exp);
    expect(r.verdict).toBe('failed');
    expect(r.entries[0]?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(r.brokenAt).toMatchObject({ position: r.entries[2]!.position, code: 'CHAIN_HASH_MISMATCH' });
    expect(r.uncomputable.count).toBeGreaterThan(0);
    expect(uncomputableNote(r.uncomputable)).toMatch(/^Beside that, \d+ signature checks under Ed25519 could not be computed on this host \(CHAIN_UNSUPPORTED_ALGORITHM\): not checked here, so neither verified nor refuted\.$/);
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
    expect(r.uncomputable).toEqual({ count: 2, algorithms: [{ algorithm: 'Ed25519', cause: 'host' }], consequences: [], assumed: 'data-and-key-statements', anchorAlgorithms: [] });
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
    expect(r.uncomputable).toEqual({ count: 3, algorithms: [{ algorithm: 'ES512', cause: 'build' }], consequences: [] });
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
    // getFips() is 1 here: the provider refused it, whatever the Node.js build.
    expect(both).toMatch(/ML-DSA-65, but this HOST RUNTIME refused to compute it because the OpenSSL FIPS provider active on this host did not compute it\./);
    expect(both).not.toMatch(/predates ML-DSA/);
    expect(both).toMatch(/Upgrade the verifier/);
    const one = unverifiableDetail({ count: 1, algorithms: [] });
    expect(one).toMatch(/^1 signature check could not be computed/);
    expect(one).toMatch(/upgrade the verifier or Node\.js/);
  });
});

describe('verifyAsIfHostComputed', () => {
  it('changes only the host refusals, only inside the call, and withdraws on a throw', () => {
    const ed = algorithmByName('Ed25519')!;
    const es512 = algorithmByName('ES512')!;
    const edKey = makeKey('Ed25519').publicKey;
    expect(runtimeCanCompute(ed)).toBe(false);
    expect(verifyAsIfHostComputed(() => [runtimeCanCompute(ed), runtimeCanCompute(es512), isVerifyingAsIfHostComputed(), uncomputableAlgorithm(edKey)])).toEqual([true, false, true, { algorithm: 'Ed25519', cause: 'host' }]);
    expect(() => verifyAsIfHostComputed(() => {
      throw new Error('inside');
    })).toThrow('inside');
    expect(isVerifyingAsIfHostComputed()).toBe(false);
    expect(runtimeCanCompute(ed)).toBe(false);
    expect(uncomputableAlgorithm(edKey)).toEqual({ algorithm: 'Ed25519', cause: 'host' });
  });
});
