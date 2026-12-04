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
const { es384Forgeries, ed25519HistoryEs384Successor, load, twoEd25519KeysThenEs384 } = await import('./export-fixtures.js');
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

describe('under the ES384 pin alone, a key is trusted through the half of a statement this host computed', () => {
  for (const [shape, retiredAt] of [['without a closure', undefined], ['with a closure', '2026-12-04T00:00:00.000000Z']] as const) {
    it(`the genuine pre-move history ${shape} is unverifiable, with only data signatures assumed`, () => {
      const g = ed25519HistoryEs384Successor({ retiredAt });
      const before = { ...reruns };
      const r = verifyAuditExport(g.exp, { trustAnchors: [g.pin] });
      expect(r.verdict).toBe('unverifiable');
      expect(reruns.all).toBe(before.all);
      expect(reruns.data).toBe(before.data + 1);
      expect(r.uncomputable).toMatchObject({ assumed: 'data', consequences: [] });
      expect(r.uncomputable.anchorAlgorithms).toBeUndefined();
      expect(unverifiableDetail(r.uncomputable)).toMatch(/Every key a signature here was checked under was trusted through signatures this host computed; only signatures over data were left unchecked\./);
      // The primary run's reading does not change: the Ed25519 key is undecided.
      expect(r.keyTrust.undecidedKeyIds).toEqual([g.ed25519.kid]);
    });
  }

  for (const [label, half] of [['all-zero', new Uint8Array(64)], ['63-byte', new Uint8Array(63).fill(7)]] as const) {
    it(`a succession whose refused Ed25519 half is ${label} is invalid, not partly computed: the Ed25519 key is not reached, and the result is failed`, () => {
      const g = ed25519HistoryEs384Successor({ endorserHalf: half });
      const r = verifyAuditExport(g.exp, { trustAnchors: [g.pin] });
      expect(r.verdict).toBe('failed');
      expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
      expect(r.keyTrust.findings.map((x) => x.code)).toContain('KEY_STATEMENT_INVALID');
    });
  }

  it('a two-Ed25519-key history (Ed1 to Ed2 to ES384) is failed: Ed1 is reached from Ed2 only through Ed2\'s refused half, and the report names why', () => {
    const t = twoEd25519KeysThenEs384();
    const r = verifyAuditExport(t.exp, { trustAnchors: [t.pin] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('KEY_STATEMENT_INVALID');
    expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    // Ed2 is reached through the ES384 key's own half; its admission is
    // signed by Ed1, which no step this host computed reaches.
    const finding = r.keyTrust.findings.find((x) => x.code === 'KEY_STATEMENT_INVALID');
    expect(finding?.keyId).toBe(t.ed2.kid);
    expect(finding?.detail).toContain(`signed by ${t.ed1.kid}`);
    expect(r.entries[0]!.detail).toContain(`Key ${t.ed1.kid} is linked to a pinned anchor only through a key statement signed under an algorithm this host cannot compute`);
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

  it('an anchor that names no key here counts as no computable anchor, and reads as no pin does', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const r = verifyAuditExport(g.exp, { trustAnchors: [`sha256:${'ab'.repeat(32)}`] });
    expect(r.verdict).toBe('unverifiable');
    expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', pinUnmet: true });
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

  it('a failed result names a failure that is not a could-not-compute, over every fixture here', () => {
    const f = es384Forgeries();
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const open = ed25519HistoryEs384Successor();
    const t = twoEd25519KeysThenEs384();
    const altered = structuredClone(g.exp);
    altered.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
    const runs: Array<[Export, string[]]> = [
      ...Object.values(f.rows).flatMap((exp) => [[exp, [f.pin]], [exp, [f.edPin, f.pin]], [exp, [f.edPin]], [exp, []]] as Array<[Export, string[]]>),
      [lastSignedWith(new Uint8Array(64)), []],
      ...[0, 10, 63, 65, 200].map((n) => [lastSignedWith(new Uint8Array(n).fill(7)), []] as [Export, string[]]),
      [altered, [g.edPin]], [altered, [g.pin]], [altered, [g.edPin, g.pin]], [altered, []],
      ...[g, open].flatMap((h) => [[h.exp, [h.pin]], [h.exp, [h.edPin]], [h.exp, [h.edPin, h.pin]], [h.exp, []]] as Array<[Export, string[]]>),
      [t.exp, [t.pin]], [t.exp, []],
    ];
    let failed = 0;
    for (const [exp, anchors] of runs) {
      const r = verifyAuditExport(exp, anchors.length > 0 ? { trustAnchors: anchors } : {});
      if (r.verdict !== 'failed') continue;
      failed++;
      expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    }
    expect(failed).toBeGreaterThan(30);
  });
});

// The same rows under this file's verify() refusal.
const { fipsRouteProperty } = await import('./fips-route-property.js');
fipsRouteProperty(verifyAuditExport);

describe('a pin that names no key in the input', () => {
  const OTHER = `sha256:${'1b'.repeat(32)}`;

  it('reads a genuine pre-move history as unverifiable, as it reads with no pin, and says the pin anchored nothing', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const unpinned = verifyAuditExport(structuredClone(g.exp));
    expect(unpinned.verdict).toBe('unverifiable');
    const r = verifyAuditExport(structuredClone(g.exp), { trustAnchors: [OTHER] });
    expect(r.verdict).toBe('unverifiable');
    expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: [], pinUnmet: true });
    const text = unverifiableDetail(r.uncomputable);
    expect(text).toContain('The trust anchor given names no key in this input, so it anchored nothing, and no key was established on this host.');
    expect(text).not.toContain('Nothing was found wrong');
    expect(unpinned.uncomputable).not.toHaveProperty('pinUnmet');
  });

  it('still reads an altered history as failed', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const exp = structuredClone(g.exp);
    exp.entries.at(-1)!.payload = { altered: true };
    const r = verifyAuditExport(exp, { trustAnchors: [OTHER] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
  });

  it('leaves a record this host passes without the pin as unanchored', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-09-03T00:00:00.000000Z', entriesUnder: 'ES384' });
    expect(verifyAuditExport(structuredClone(g.exp)).verdict).toBe('unanchored');
    const r = verifyAuditExport(structuredClone(g.exp), { trustAnchors: [OTHER] });
    expect(r.verdict).toBe('unanchored');
    expect(r.uncomputable).not.toHaveProperty('pinUnmet');
  });

  it('beside the pin this host computes, reads as that pin alone', () => {
    const g = ed25519HistoryEs384Successor({ retiredAt: '2026-12-04T00:00:00.000000Z' });
    const alone = verifyAuditExport(structuredClone(g.exp), { trustAnchors: [g.pin] });
    const both = verifyAuditExport(structuredClone(g.exp), { trustAnchors: [OTHER, g.pin] });
    expect(both.verdict).toBe(alone.verdict);
    expect(both.uncomputable.assumed).toBe('data');
  });
});
