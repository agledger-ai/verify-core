import { describe, it, expect, vi } from 'vitest';
import { decode as cborDecode } from 'cborg';

/**
 * A Node.js build that cannot LOAD an ML-DSA key, at the site that judges a
 * history seal's key before computing under it. The seal must read as signed
 * under an algorithm this host refused (unsupported outside the
 * counterfactual rerun), never as signed by a key that is not ML-DSA.
 */
const ML_DSA_OID_PREFIX = Buffer.from('300b06096086480165030403', 'hex');

vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const isMlDsa = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    return key instanceof Uint8Array && Buffer.from(key).subarray(4, 16).equals(ML_DSA_OID_PREFIX);
  };
  return {
    ...actual,
    default: actual,
    createPublicKey: (input: unknown) => {
      if (isMlDsa(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { resolveKeyAlgorithm } = await import('../primitives.js');
const { verifyAuditExport } = await import('../audit-export.js');
const { judgeHistorySeal } = await import('../history-seal.js');
const { sealed } = await import('./history-seal-fixtures.js');
const { makeKey } = await import('./key-statements-helpers.js');

describe('a history seal whose ML-DSA key this host cannot load', () => {
  it('the simulation holds: the key does not load', () => {
    expect(resolveKeyAlgorithm(makeKey('ML-DSA-65').publicKey)).toBe('unparseable');
  });

  // The seal names a closure that its own key signed, so on this host the walk
  // never counts that closure, and the export never reaches the seal's key.
  // Judged here with the closure counted, as the counterfactual rerun counts
  // it, to read the one site that decides the key.
  function judge(b: ReturnType<typeof sealed>) {
    const seal = b.exp.exportMetadata.historySeals![0]! as { coseSign1: string };
    const [, , payloadBstr] = cborDecode(Buffer.from(seal.coseSign1, 'base64').subarray(1), { useMaps: true }) as [unknown, unknown, Uint8Array];
    const payload = cborDecode(payloadBstr, { useMaps: true }) as Map<string, unknown>;
    const subject = payload.get('subject') as Map<string, string>;
    const keys = new Map([b.classical, b.pq].map((k) => [k.kid, { keyId: k.kid, spkiBase64: k.publicKey, source: 'supplied', trust: 'anchored' }]));
    const closure = { digest: payload.get('closure') as string, endorserKeyId: b.pq.kid, retiredAt: subject.get('retiredAt')!, history: { seal: payload.get('seal') as string, root: Buffer.from(payload.get('root') as Uint8Array).toString('hex'), treeSize: payload.get('treeSize') as number } };
    const trust = { closures: new Map([[b.classical.digest, [closure]]]) };
    return judgeHistorySeal(seal as never, keys as never, trust as never);
  }

  it('reads the seal\'s key as one this host refused, never as a key that is not ML-DSA', () => {
    const judged = judge(sealed());
    expect(judged.state).toBe('unsupported');
    expect(judged.detail).toMatch(/ML-DSA-65.*NOT tamper evidence/s);
  });

  it('a seal signed by a classical key still reads as not an ML-DSA seal', () => {
    const b = sealed();
    b.pq = makeKey('ES384');
    const seal = b.exp.exportMetadata.historySeals![0]!;
    b.exp.exportMetadata.signingPublicKeys![seal.signingKeyId as string] = b.pq.publicKey;
    b.pq = { ...b.pq, kid: seal.signingKeyId as string };
    const judged = judge(b);
    expect(judged.state).toBe('invalid');
    expect(judged.detail).toMatch(/not an ML-DSA key/);
  });

  it('the export pinned on the ML-DSA key alone is unverifiable, with every key statement assumed, and with an entry altered is failed', () => {
    const b = sealed();
    const r = verifyAuditExport(b.exp, { trustAnchors: [`sha256:${b.pq.digest}`] });
    expect(r.verdict).toBe('unverifiable');
    expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: ['ML-DSA-65'] });
    const altered = sealed();
    altered.exp.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
    expect(verifyAuditExport(altered.exp, { trustAnchors: [`sha256:${altered.pq.digest}`] }).verdict).toBe('failed');
  });

  it('pinned on both keys, the Ed25519 pin is one this host computes: the closure the ML-DSA key signed is not assumed, and the result is failed', () => {
    const b = sealed();
    const r = verifyAuditExport(b.exp, { trustAnchors: [`sha256:${b.classical.digest}`, `sha256:${b.pq.digest}`] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('KEY_CLOSURE_INVALID');
  });
});
