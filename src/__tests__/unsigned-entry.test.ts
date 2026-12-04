import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyAuditExport } from '../audit-export.js';
import type { RecordAuditExportInput, SigningKeyWindow } from '../audit-export.js';
import {
  buildKeyRegistry,
  earliestKeyActivation,
  verifyChain,
  writtenWhileSigning,
  type NormalizedEntry,
} from '../chain.js';
import type { FailureCode } from '../failures.js';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { sha256Hex } from '../primitives.js';

/**
 * When an entry with no signing key id is a break (CHAIN_ENTRY_UNSIGNED) and
 * when it is only reduced coverage, graded as the Server grades
 * `signature_missing`:
 *   1. after a signed entry in the same chain, or
 *   2. written at or after the earliest activatedAt in the key set, retired
 *      keys included;
 * anything else stays a `skipped` signature. CHECKPOINT_UNSIGNED applies the
 * same instant to a checkpoint through `writtenWhileSigning`.
 *
 * Every case is derived by mutation from real corpus exports: `valid.json`
 * (signed with a key activated before its entries were written) and
 * `unsigned.json` (written before any key was registered).
 */

const HERE = import.meta.dirname;
const CONFORMANCE_DIR = join(HERE, '..', '..', 'testdata', 'conformance');

function load<T = RecordAuditExportInput>(rel: string): T {
  return JSON.parse(readFileSync(join(CONFORMANCE_DIR, rel), 'utf8')) as T;
}

/** The single real key window valid.json carries, and its key id. */
function realWindow(): { keyId: string; window: SigningKeyWindow } {
  const windows = load('export/valid.json').exportMetadata.signingKeyWindows ?? {};
  const [first] = Object.entries(windows);
  if (!first) throw new Error('valid.json must carry a signing key window');
  return { keyId: first[0], window: first[1] };
}

/** valid.json with every entry's signingKeyId nulled: a chain written after activation with no key. */
function validAllNulled(): RecordAuditExportInput {
  const exp = load('export/valid.json');
  for (const e of exp.entries) e.integrity = { ...e.integrity, signingKeyId: null };
  return exp;
}

function shiftMs(iso: string, ms: number): string {
  return new Date(Date.parse(iso) + ms).toISOString();
}

describe('rule 1: an unsigned entry after a signed one', () => {
  it('fails CHAIN_ENTRY_UNSIGNED at the unsigned position, with no key window anywhere', () => {
    const exp = load('export/valid.json');
    // Strip every activation time so only the signed-before half can fire.
    delete exp.exportMetadata.signingKeyWindows;
    exp.entries[1]!.integrity = { ...exp.entries[1]!.integrity, signingKeyId: null };
    const result = verifyAuditExport(exp, { publicKeys: load<Record<string, string>>('export/keys-oob.json') });
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 2, code: 'CHAIN_ENTRY_UNSIGNED' });
    expect(result.entries[0]).toMatchObject({ position: 1, valid: true, signature: 'ok' });
    expect(result.entries[1]).toMatchObject({ position: 2, valid: false, signature: 'not-checked' });
    expect(result.optionalChecks.key_temporal).toBe('skipped_no_input');
  });

  it('fires on the tip entry too, the shape a keyless writer leaves', () => {
    const exp = load('export/valid.json');
    delete exp.exportMetadata.signingKeyWindows;
    const last = exp.entries.length - 1;
    exp.entries[last]!.integrity = { ...exp.entries[last]!.integrity, signingKeyId: null };
    const result = verifyAuditExport(exp);
    expect(result.brokenAt).toMatchObject({ position: exp.entries.length, code: 'CHAIN_ENTRY_UNSIGNED' });
    expect(result.verifiedEntries).toBe(exp.entries.length - 1);
  });
});

describe('rule 2: an unsigned entry written once the install signs', () => {
  it('an all-unsigned chain with no keys is reduced coverage, not a break', () => {
    const exp = load('export/unsigned.json');
    expect(exp.exportMetadata.signingKeyWindows).toEqual({});
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(true);
    expect(result.signatureCoverage).toMatchObject({ signed: 0, unsigned: 0, skipped: 3 });
  });

  it('stays reduced coverage with caller keys that carry no activatedAt', () => {
    const result = verifyAuditExport(validAllNulled(), {
      publicKeys: load<Record<string, string>>('export/keys-oob.json'),
    });
    // valid.json's own export window still applies: the caller keys inherit it.
    expect(result.brokenAt?.code).toBe('CHAIN_ENTRY_UNSIGNED');

    const noWindows = validAllNulled();
    delete noWindows.exportMetadata.signingKeyWindows;
    const bare = verifyAuditExport(noWindows, {
      publicKeys: load<Record<string, string>>('export/keys-oob.json'),
    });
    expect(bare.valid).toBe(true);
    expect(bare.signatureCoverage.skipped).toBe(noWindows.entries.length);
  });

  it('an unsigned entry written before the earliest activatedAt is not a break', () => {
    const exp = load('export/unsigned.json');
    const { keyId, window } = realWindow();
    // The generator writes this chain before registering the key valid.json
    // was signed with, so the real window postdates every entry here.
    for (const e of exp.entries) expect(Date.parse(e.createdAt!)).toBeLessThan(Date.parse(window.activatedAt));
    exp.exportMetadata.signingKeyWindows = { [keyId]: window };
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(true);
    expect(result.signatureCoverage.skipped).toBe(3);
  });

  it('an unsigned entry written after activation of a key that is already retired is a break', () => {
    const exp = validAllNulled();
    const { keyId, window } = realWindow();
    // The only key in the set was retired before the first entry was written.
    const retiredAt = shiftMs(window.activatedAt, 1);
    expect(Date.parse(exp.entries[0]!.createdAt!)).toBeGreaterThan(Date.parse(retiredAt));
    exp.exportMetadata.signingKeyWindows = { [keyId]: { activatedAt: window.activatedAt, retiredAt } };
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ENTRY_UNSIGNED' });
    expect(result.brokenAt?.detail).toContain(window.activatedAt);
  });

  it('counts a window the export lists for a key it carries no public key for', () => {
    const exp = validAllNulled();
    const { keyId, window } = realWindow();
    exp.exportMetadata.signingPublicKeys = {};
    exp.exportMetadata.signingKeyWindows = {
      [keyId]: { activatedAt: window.activatedAt, retiredAt: shiftMs(window.activatedAt, 1) },
    };
    const result = verifyAuditExport(exp);
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ENTRY_UNSIGNED' });
  });

  it('takes the earliest activation across several keys', () => {
    const exp = validAllNulled();
    const created = exp.entries[0]!.createdAt!;
    exp.exportMetadata.signingKeyWindows = {
      later: { activatedAt: shiftMs(created, 60_000), retiredAt: null },
      earlier: { activatedAt: shiftMs(created, -60_000), retiredAt: shiftMs(created, -30_000) },
    };
    expect(verifyAuditExport(exp).brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ENTRY_UNSIGNED' });
  });

  it('is inclusive at the activation instant and silent one millisecond before it', () => {
    const created = validAllNulled().entries[0]!.createdAt!;

    const at = validAllNulled();
    delete at.exportMetadata.signingKeyWindows;
    at.entries.splice(1);
    at.exportMetadata.totalEntries = 1;
    at.exportMetadata.signingKeyWindows = { k: { activatedAt: created, retiredAt: null } };
    expect(verifyAuditExport(at).brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ENTRY_UNSIGNED' });

    const before = validAllNulled();
    before.entries.splice(1);
    before.exportMetadata.totalEntries = 1;
    // The coverage fields describe the chain the export carries.
    Object.assign(before.exportMetadata.checkpointEvidence ?? {}, { lastEntryPosition: 1, uncoveredEntries: 1 });
    before.exportMetadata.signingKeyWindows = { k: { activatedAt: shiftMs(created, 1), retiredAt: null } };
    expect(verifyAuditExport(before).valid).toBe(true);
  });

  it('reads caller-supplied activatedAt when the export carries no windows', () => {
    const exp = validAllNulled();
    delete exp.exportMetadata.signingKeyWindows;
    const { keyId, window } = realWindow();
    const spki = load<Record<string, string>>('export/keys-oob.json')[keyId]!;
    const result = verifyAuditExport(exp, {
      publicKeys: [{ keyId, publicKey: spki, activatedAt: window.activatedAt, retiredAt: shiftMs(window.activatedAt, 1) }],
    });
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ENTRY_UNSIGNED' });
  });

  it("prefers the caller's window for a key over the export's, as the key-window check does", () => {
    const exp = validAllNulled();
    const { keyId } = realWindow();
    const lastCreated = exp.entries.at(-1)!.createdAt!;
    const spki = load<Record<string, string>>('export/keys-oob.json')[keyId]!;
    const result = verifyAuditExport(exp, {
      publicKeys: [{ keyId, publicKey: spki, activatedAt: shiftMs(lastCreated, 1), retiredAt: null }],
    });
    expect(result.valid).toBe(true);
  });

  it('an unsigned entry with no createdAt cannot be placed before signing began, and fails closed', () => {
    for (const blank of [undefined, null, 'garbage']) {
      const exp = validAllNulled();
      for (const e of exp.entries) {
        if (blank === undefined) delete e.createdAt;
        else e.createdAt = blank;
      }
      const result = verifyAuditExport(exp);
      expect(result.valid).toBe(false);
      expect(result.brokenAt).toMatchObject({ position: 1, code: 'CHAIN_MALFORMED_ENTRY' });
      expect(result.brokenAt?.detail).toBe(
        `Entry has no signingKeyId and no parseable createdAt, so it cannot be placed before the earliest signing key activation ${realWindow().window.activatedAt}.`,
      );
    }
  });

  it('with no instant from which the install signs, an unsigned entry needs no createdAt', () => {
    const exp = validAllNulled();
    delete exp.exportMetadata.signingKeyWindows;
    for (const e of exp.entries) delete e.createdAt;
    expect(verifyAuditExport(exp).valid).toBe(true);
  });
});

describe('a tamper finding on an unsigned entry keeps its own code', () => {
  // Every structural check runs before the unsigned grading, so nulling the
  // key id on a tampered entry must not turn its finding into
  // CHAIN_ENTRY_UNSIGNED.
  const STRUCTURAL: ReadonlySet<FailureCode> = new Set<FailureCode>([
    'CHAIN_POSITION_GAP',
    'CHAIN_GENESIS_INVALID',
    'CHAIN_LINK_BROKEN',
    'CHAIN_HASH_MISMATCH',
    'CHAIN_MALFORMED_ENTRY',
    'CHAIN_COSE_DECODE_FAILED',
    'CHAIN_COSE_HEADER_MISMATCH',
    'CHAIN_PAYLOAD_BINDING_MISMATCH',
    'CHAIN_ACTOR_ATTRIBUTION_MISMATCH',
    'CHAIN_OIDC_ACTOR_MISMATCH',
  ]);
  interface Vector { file: string; expect: string; failureCode?: FailureCode; brokenAt?: number }
  const vectors = load<{ vectors: Vector[] }>('manifest-export.json').vectors.filter(
    (v) => v.expect === 'fail' && v.failureCode !== undefined && STRUCTURAL.has(v.failureCode),
  );

  it('covers the corpus structural vectors', () => {
    expect(vectors.length).toBeGreaterThanOrEqual(8);
  });

  for (const v of vectors) {
    it(`${v.file} still fails ${v.failureCode} with the broken entry's key id nulled`, () => {
      const exp = load(v.file);
      const at = v.brokenAt ?? 1;
      // Signed entries precede it, so both halves of the rule would fire here
      // if the grading ran ahead of the structural checks.
      let nulled = 0;
      for (const e of exp.entries) {
        if ((e.chainPosition ?? e.position) === at && e.integrity) {
          e.integrity = { ...e.integrity, signingKeyId: null };
          nulled++;
        }
      }
      expect(nulled).toBeGreaterThan(0);
      const result = verifyAuditExport(exp);
      expect(result.brokenAt?.code).toBe(v.failureCode);
      if (v.brokenAt !== undefined) expect(result.brokenAt?.position).toBe(v.brokenAt);
    });
  }
});

describe('verifyChain derives the instant from its keys (the dump path)', () => {
  function nulledEntries(): NormalizedEntry[] {
    const exp = load('export/valid.json');
    return exp.entries.map((e) => ({
      scopeId: exp.exportMetadata.recordId,
      chainPosition: e.chainPosition!,
      payloadHash: e.integrity.payloadHash,
      previousHash: e.integrity.previousHash,
      coseSign1: e.integrity.coseSign1,
      signingKeyId: null,
      createdAt: e.createdAt!,
    }));
  }

  function registryWithWindow() {
    const { keyId, window } = realWindow();
    const spki = load<Record<string, string>>('export/keys-oob.json')[keyId]!;
    return buildKeyRegistry([
      { keyId, spkiBase64: spki, source: 'embedded', activatedAt: window.activatedAt, retiredAt: shiftMs(window.activatedAt, 1) },
    ]);
  }

  it('breaks with the key set only', () => {
    const result = verifyChain(nulledEntries(), registryWithWindow());
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ENTRY_UNSIGNED' });
  });

  it('signingSince: null switches off only the time half', () => {
    expect(verifyChain(nulledEntries(), registryWithWindow(), { signingSince: null }).valid).toBe(true);
  });

  it('an unparseable signingSince throws rather than switching the check off', () => {
    expect(() => verifyChain(nulledEntries(), registryWithWindow(), { signingSince: 'soon' })).toThrow(TypeError);
  });
});

describe('the checkpoint rule and its helpers', () => {
  const { window } = realWindow();

  it('earliestKeyActivation takes the minimum, retired keys included, and ignores keys without a usable time', () => {
    expect(earliestKeyActivation([])).toBeNull();
    expect(earliestKeyActivation([{}, { activatedAt: null }, { activatedAt: 'not a time' }])).toBeNull();
    const retired = shiftMs(window.activatedAt, -5_000);
    expect(earliestKeyActivation([{ activatedAt: window.activatedAt }, { activatedAt: retired }, {}])).toBe(retired);
  });

  it('an unsigned checkpoint at or after the instant is CHECKPOINT_UNSIGNED territory; before it is not', () => {
    expect(writtenWhileSigning(window.activatedAt, window.activatedAt)).toBe(true);
    expect(writtenWhileSigning(shiftMs(window.activatedAt, 1), window.activatedAt)).toBe(true);
    expect(writtenWhileSigning(shiftMs(window.activatedAt, -1), window.activatedAt)).toBe(false);
  });

  it('with no instant from which the install signs, no row has to be signed', () => {
    expect(writtenWhileSigning(window.activatedAt, null)).toBe(false);
    expect(writtenWhileSigning(undefined, undefined)).toBe(false);
    expect(writtenWhileSigning(window.activatedAt, 'garbage')).toBe(false);
  });

  it('a row with no readable time, once signing began, fails closed rather than reading as early history', () => {
    for (const blank of [undefined, null, '', 'garbage', 7, '2026-09-01T00:00:00', '2026-02-30T00:00:00.000000Z']) {
      expect(writtenWhileSigning(blank, window.activatedAt)).toBe(true);
    }
  });
});

describe('an unsigned entry is classified by its null signingKeyId, whatever its envelope carries', () => {
  /**
   * Re-encode an unsigned entry's envelope with another header `alg` and
   * another zero-filled signature length, relinking it to `previousHash`.
   */
  function reEncode(coseSign1: string, alg: number, signatureLength: number, previousHash: string | null): string {
    const [protectedBstr, unprotectedHeader, payload] = cborDecode(Buffer.from(coseSign1, 'base64'), {
      useMaps: true,
      tags: { 18: (inner: () => unknown) => inner() },
    }) as [Uint8Array, unknown, Uint8Array];
    const header = cborDecode(protectedBstr, { useMaps: true }) as Map<number, unknown>;
    header.set(1, alg);
    const claim = header.get(-65537) as Map<number, unknown>;
    claim.set(2, previousHash === null ? null : Uint8Array.from(Buffer.from(previousHash, 'hex')));
    const inner = cborEncode([cborEncode(header, rfc8949EncodeOptions), unprotectedHeader, payload, new Uint8Array(signatureLength)], rfc8949EncodeOptions);
    return Buffer.concat([Buffer.from([0xd2]), Buffer.from(inner)]).toString('base64');
  }

  /** unsigned.json with each entry's envelope under the given `alg` and sentinel length, hashes relinked. */
  function unsignedAs(shapes: ReadonlyArray<{ alg: number; length: number }>): RecordAuditExportInput {
    const exp = load('export/unsigned.json');
    let previous: string | null = null;
    exp.entries.forEach((e, i) => {
      const shape = shapes[i] ?? shapes.at(-1)!;
      const coseSign1 = reEncode(e.integrity.coseSign1!, shape.alg, shape.length, previous);
      const payloadHash = sha256Hex(Buffer.from(coseSign1, 'base64'));
      e.integrity = { ...e.integrity, coseSign1, payloadHash, previousHash: previous };
      previous = payloadHash;
    });
    delete exp.exportMetadata.checkpointEvidence;
    return exp;
  }

  const OLD = { alg: -8, length: 64 };
  const ML_DSA_87 = { alg: -50, length: 4627 };
  const ES384 = { alg: -35, length: 96 };

  it('reads an ML-DSA-87 shaped unsigned entry (alg -50, 4627 zero bytes) as reduced coverage', () => {
    const result = verifyAuditExport(unsignedAs([ML_DSA_87]));
    expect(result.valid).toBe(true);
    expect(result.signatureCoverage).toMatchObject({ signed: 0, skipped: 3 });
  });

  it('reads one chain that holds both the Ed25519 shaped and the ML-DSA-87 shaped unsigned entries', () => {
    const result = verifyAuditExport(unsignedAs([OLD, ML_DSA_87, ES384]));
    expect(result.valid).toBe(true);
    expect(result.entries.map((e) => e.signature)).toEqual(['skipped', 'skipped', 'skipped']);
  });

  it('does not read a zero-filled signature as unsigned when the entry names a key', () => {
    const exp = load('export/valid.json');
    const [keyId] = Object.keys(exp.exportMetadata.signingKeyWindows ?? {});
    const unsigned = unsignedAs([ML_DSA_87]);
    unsigned.exportMetadata.signingPublicKeys = exp.exportMetadata.signingPublicKeys;
    unsigned.entries[0]!.integrity = { ...unsigned.entries[0]!.integrity, signingKeyId: keyId! };
    const result = verifyAuditExport(unsigned, { publicKeys: load<Record<string, string>>('export/keys-oob.json') });
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.position).toBe(1);
  });
});
