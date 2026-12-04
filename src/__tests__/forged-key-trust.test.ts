import { describe, it, expect, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';

/**
 * A host whose OpenSSL FIPS provider refuses EdDSA. Under a trust anchor this
 * host computes, a key is trusted only through signatures this host computed:
 * the rerun behind `unverifiable` assumes no key statement there, so a forged
 * succession whose Ed25519 endorsement is random bytes admits nothing, and
 * every forgery reads `failed`. Checks that need no computation (the
 * all-zero sentinel, the signature's length) read the same on every host.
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
      if (isEd25519(key)) throw Object.assign(new Error('operation not supported for this keytype'), { code: 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE' });
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const reruns = vi.hoisted(() => ({ all: 0, data: 0 }));
vi.mock('../primitives.js', async () => {
  const actual = await vi.importActual<typeof import('../primitives.js')>('../primitives.js');
  return {
    ...actual,
    verifyAsIfHostComputed: <T>(run: () => T, options?: { statements: boolean }): T => {
      if (options?.statements === false) reruns.data++;
      else reruns.all++;
      return actual.verifyAsIfHostComputed(run, options);
    },
  };
});

const { verifyAuditExport } = await import('../audit-export.js');
const { unverifiableDetail } = await import('../primitives.js');
const { es384Forgeries, ed25519HistoryEs384Successor, load } = await import('./export-fixtures.js');
type Export = import('../audit-export.js').RecordAuditExportInput;

describe('forgeries under a trust anchor this host computes', () => {
  const f = es384Forgeries();

  it('the genuine ES384 record reads trusted under the ES384 pin and under both pins', () => {
    expect(verifyAuditExport(f.genuine, { trustAnchors: [f.pin] }).verdict).toBe('trusted');
    expect(verifyAuditExport(f.genuine, { trustAnchors: [f.edPin, f.pin] }).verdict).toBe('trusted');
  });

  for (const [name, exp] of Object.entries(f.rows)) {
    for (const [label, anchors] of [['the ES384 pin', [f.pin]], ['both pins', [f.edPin, f.pin]]] as const) {
      it(`${name}, under ${label}: failed, with the rerun assuming data signatures only`, () => {
        const before = { ...reruns };
        const r = verifyAuditExport(exp, { trustAnchors: [...anchors] });
        expect(r.verdict).toBe('failed');
        expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
        expect(reruns.all).toBe(before.all);
      });
    }
  }

  it('the forged succession reads failed and names the attacker key as unanchored', () => {
    const r = verifyAuditExport(f.rows['rewritten, with a forged succession']!, { trustAnchors: [f.pin] });
    expect(r.brokenAt).toMatchObject({ code: 'CHAIN_SIGNING_KEY_UNANCHORED' });
    expect(r.brokenAt?.detail).toContain(f.attacker.kid);
  });
});

describe('with no anchor this host computes, the full rerun applies and the text claims nothing about the keys', () => {
  it('the genuine pre-move history under the Ed25519 pin alone, and unpinned', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    for (const [anchors, named] of [[[g.edPin], ['Ed25519']], [[], []]] as const) {
      const before = reruns.all;
      const r = verifyAuditExport(g.exp, anchors.length > 0 ? { trustAnchors: [...anchors] } : {});
      expect(r.verdict).toBe('unverifiable');
      expect(reruns.all).toBe(before + 1);
      expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: named });
      const detail = unverifiableDetail(r.uncomputable);
      expect(detail).not.toMatch(/Nothing was found wrong|with them verified, nothing fails|NOT tamper evidence|not evidence of tampering/);
      expect(detail).toMatch(/pin the Server's current key of an algorithm this host computes \(confirm it with the Server's operator\), or re-run the verification on a host whose runtime computes Ed25519/);
    }
  });

  it('an anchor that names no key here counts as no computable anchor, and the pin is not met', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const r = verifyAuditExport(g.exp, { trustAnchors: [`sha256:${'ab'.repeat(32)}`] });
    expect(r.verdict).not.toBe('unverifiable');
    expect(r.verdict).toBe('failed');
  });
});

/** valid.json (Ed25519 entries) with the last entry's signature replaced and its hash recomputed. */
function lastSignedWith(signature: Uint8Array): Export {
  const exp = load('valid.json');
  delete exp.exportMetadata.checkpointEvidence;
  const e = exp.entries.at(-1)!;
  const [prot, unprot, payload] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
  const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, unprot, payload, signature], rfc8949EncodeOptions))]);
  e.integrity.coseSign1 = envelope.toString('base64');
  e.integrity.payloadHash = createHash('sha256').update(envelope).digest('hex');
  return exp;
}

describe('checks that need no computation read the same on every host', () => {
  it('an all-zero Ed25519 signature is a named failure, never a could-not-compute', () => {
    const exp = lastSignedWith(new Uint8Array(64));
    for (const options of [{}, { trustAnchors: [exp.exportMetadata.anchoredFrom as string] }]) {
      const r = verifyAuditExport(exp, options);
      expect(r.verdict).toBe('failed');
      expect(r.entries.at(-1)).toMatchObject({ code: 'CHAIN_SIGNATURE_INVALID' });
      expect(r.brokenAt).toMatchObject({ position: exp.entries.length, code: 'CHAIN_SIGNATURE_INVALID' });
    }
  });

  for (const length of [0, 10, 63, 65, 200]) {
    it(`a ${length}-byte signature on an Ed25519 entry is CHAIN_SIGNATURE_INVALID`, () => {
      const exp = lastSignedWith(new Uint8Array(length).fill(7));
      const r = verifyAuditExport(exp);
      expect(r.verdict).toBe('failed');
      expect(r.entries.at(-1)).toMatchObject({ code: 'CHAIN_SIGNATURE_INVALID' });
      expect(r.brokenAt?.code).toBe('CHAIN_SIGNATURE_INVALID');
    });
  }

  it('a failed result names a failure that is not a could-not-compute, over every fixture here but one', () => {
    const f = es384Forgeries();
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const altered = structuredClone(g.exp);
    altered.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
    const runs: Array<[Export, string[]]> = [
      ...Object.values(f.rows).flatMap((exp) => [[exp, [f.pin]], [exp, [f.edPin, f.pin]], [exp, [f.edPin]], [exp, []]] as Array<[Export, string[]]>),
      [lastSignedWith(new Uint8Array(64)), []],
      ...[0, 10, 63, 65, 200].map((n) => [lastSignedWith(new Uint8Array(n).fill(7)), []] as [Export, string[]]),
      [altered, [g.edPin]], [altered, [g.pin]], [altered, [g.edPin, g.pin]], [altered, []],
    ];
    for (const [exp, anchors] of runs) {
      const r = verifyAuditExport(exp, anchors.length > 0 ? { trustAnchors: anchors } : {});
      if (r.verdict === 'failed') expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    }
    // The one exception: the genuine pre-move history under the ES384 pin
    // alone. Its Ed25519 key is reached only through the Ed25519 half of the
    // succession, which a rerun under a pin this host computes does not
    // assume, so it stays undecided and every failure is a could-not-compute.
    const r = verifyAuditExport(g.exp, { trustAnchors: [g.pin] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(r.keyTrust.undecidedKeyIds).toEqual([g.ed25519.kid]);
  });
});
