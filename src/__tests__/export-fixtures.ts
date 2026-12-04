import { readFileSync } from 'node:fs';
import { createHash, randomBytes, sign } from 'node:crypto';
import { join } from 'node:path';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { RecordAuditExportInput } from '../audit-export.js';
import { T0, T1, makeKey, ms, statement, type Stored, type TestKey } from './key-statements-helpers.js';

/** Corpus exports, and what the holder of a vault key can build from one. */

// Server 3.0.0 output, frozen here: these tests rebuild exports from it under keys of their own, so a corpus regeneration must not move them.
const EXPORT_DIR = join(import.meta.dirname, 'fixtures', 'server-3.0.0', 'export');
export const load = (name: string): RecordAuditExportInput =>
  JSON.parse(readFileSync(join(EXPORT_DIR, name), 'utf8')) as RecordAuditExportInput;

/** The COSE alg and digest of each ECDSA key a test signs entries under. */
const ECDSA: Partial<Record<TestKey['alg'], { alg: number; digest: string }>> = {
  ES256: { alg: -7, digest: 'sha256' },
  ES384: { alg: -35, digest: 'sha384' },
  ES512: { alg: -36, digest: 'sha512' },
};

/** The COSE alg of each ML-DSA parameter set. */
const ML_DSA_ALG: Partial<Record<TestKey['alg'], number>> = { 'ML-DSA-65': -49, 'ML-DSA-87': -50 };

/**
 * valid.json with every entry re-signed under `key` (or the key `keyOf` gives
 * for each entry's index) and the chain relinked:
 * what the holder of a leaked key that admitted `key` can produce.
 */
export function resignedUnder(
  keyOf: TestKey | ((index: number) => TestKey),
  editStatement?: (index: number, statement: Record<string, unknown>) => void,
  base: RecordAuditExportInput = load('valid.json'),
): RecordAuditExportInput {
  const exp = base;
  let prev: Buffer | null = null;
  for (const [i, e] of exp.entries.entries()) {
    const key = typeof keyOf === 'function' ? keyOf(i) : keyOf;
    const priv = { key: Buffer.from(key.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
    const [prot0, , payload0] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
    let payload = payload0;
    if (editStatement !== undefined) {
      const stmt = cborDecode(payload0, { useMaps: false }) as Record<string, unknown>;
      editStatement(i, stmt);
      payload = cborEncode(stmt, rfc8949EncodeOptions);
    }
    const header = cborDecode(prot0, { useMaps: true }) as Map<number, unknown>;
    header.set(4, Uint8Array.from(Buffer.from(key.kid, 'hex')));
    const ecdsa = ECDSA[key.alg];
    header.set(1, ecdsa !== undefined ? ecdsa.alg : ML_DSA_ALG[key.alg] ?? -8);
    (header.get(-65537) as Map<number, unknown>).set(1, e.chainPosition);
    (header.get(-65537) as Map<number, unknown>).set(2, prev === null ? null : Uint8Array.from(prev));
    const prot = cborEncode(header, rfc8949EncodeOptions);
    const tbs = cborEncode(['Signature1', prot, new Uint8Array(0), payload], rfc8949EncodeOptions);
    const sig = ecdsa !== undefined ? sign(ecdsa.digest, tbs, { ...priv, dsaEncoding: 'ieee-p1363' }) : sign(null, tbs, priv);
    const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, new Map(), payload, Uint8Array.from(sig)], rfc8949EncodeOptions))]);
    const hash = createHash('sha256').update(envelope).digest();
    e.integrity.coseSign1 = envelope.toString('base64');
    e.integrity.payloadHash = hash.toString('hex');
    e.integrity.previousHash = prev === null ? null : prev.toString('hex');
    e.integrity.signingKeyId = key.kid;
    prev = hash;
  }
  return exp;
}

export const published = (st: Stored, createdAt?: string) => ({
  ...(createdAt !== undefined ? { id: st.id, createdAt } : {}),
  kind: st.kind,
  cose: st.cose.map((b) => Buffer.from(b as Uint8Array).toString('base64')),
});

/**
 * valid.json re-signed under a key K that a genesis root G admitted, with
 * both statements and windows in the export: pin `pin` (G) and distrust K,
 * the shape a leak takes, since a key is never both pinned and distrusted.
 */
export function underAdmittedKey(): { exp: RecordAuditExportInput; pin: string; key: TestKey } {
  const g = makeKey();
  const k = makeKey();
  const genesis = statement('genesis', g, { signers: [g], activatedAt: T0 });
  const succ = statement('succession', k, { endorser: g, signers: [g, k], activatedAt: T1 });
  const exp = resignedUnder(k);
  const m = exp.exportMetadata;
  m.signingPublicKeys = { [g.kid]: g.publicKey, [k.kid]: k.publicKey };
  m.signingKeyWindows = { [g.kid]: { activatedAt: ms(T0), retiredAt: null }, [k.kid]: { activatedAt: ms(T1), retiredAt: null } };
  m.anchoredFrom = `sha256:${g.digest}`;
  m.signingKeyStatements = {
    [g.kid]: [published(genesis, '2026-09-01T00:00:00.000100Z')],
    [k.kid]: [published(succ, '2026-09-02T00:00:00.000100Z')],
  };
  return { exp, pin: `sha256:${g.digest}`, key: k };
}

/**
 * The shape a Server that took the FIPS route writes: an Ed25519 vault key
 * with its genesis, handed over to an ES384 key in a succession both signed,
 * and the export's entries signed under the Ed25519 key. Pin `pin` (the ES384
 * key): a host that computes Ed25519 reads it trusted.
 */
export function ed25519HistoryEs384Successor(
  opts: { retiredAt?: string; entriesUnder?: 'Ed25519' | 'ES384'; endorserHalf?: Uint8Array } = {},
): { exp: RecordAuditExportInput; pin: string; edPin: string; ed25519: TestKey; es384: TestKey } {
  const ed25519 = makeKey('Ed25519');
  const es384 = makeKey('ES384');
  const genesis = statement('genesis', ed25519, { signers: [ed25519], activatedAt: T0 });
  const endorserSigner = opts.endorserHalf === undefined ? ed25519 : { ...ed25519, signature: opts.endorserHalf };
  const succ = statement('succession', es384, { endorser: ed25519, signers: [endorserSigner, es384], activatedAt: T1 });
  // The closure the ES384 key signs for the Ed25519 key it took over from.
  const closure = opts.retiredAt === undefined
    ? undefined
    : statement('closure', ed25519, { endorser: es384, signers: [es384], activatedAt: T0, retiredAt: opts.retiredAt, createdAt: opts.retiredAt });
  const exp = resignedUnder(opts.entriesUnder === 'ES384' ? es384 : ed25519);
  const m = exp.exportMetadata;
  delete m.checkpointEvidence;
  m.signingPublicKeys = { [ed25519.kid]: ed25519.publicKey, [es384.kid]: es384.publicKey };
  m.signingKeyWindows = {
    [ed25519.kid]: { activatedAt: ms(T0), retiredAt: opts.retiredAt === undefined ? null : ms(opts.retiredAt) },
    [es384.kid]: { activatedAt: ms(T1), retiredAt: null },
  };
  m.anchoredFrom = `sha256:${es384.digest}`;
  m.signingKeyStatements = {
    [ed25519.kid]: [
      published(genesis, '2026-09-01T00:00:00.000100Z'),
      ...(closure === undefined ? [] : [published(closure, `${opts.retiredAt!.slice(0, 23)}100Z`)]),
    ],
    [es384.kid]: [published(succ, '2026-09-02T00:00:00.000100Z')],
  };
  return { exp, pin: `sha256:${es384.digest}`, edPin: `sha256:${ed25519.digest}`, ed25519, es384 };
}

/**
 * A Server that moved from one Ed25519 key to another and then to ES384: the
 * first entry under the first Ed25519 key, the rest under the second.
 */
export function twoEd25519KeysThenEs384(): { exp: RecordAuditExportInput; pin: string; ed1: TestKey; ed2: TestKey; es384: TestKey } {
  const ed1 = makeKey('Ed25519');
  const ed2 = makeKey('Ed25519');
  const es384 = makeKey('ES384');
  const T2 = '2026-09-03T00:00:00.000000Z';
  const genesis = statement('genesis', ed1, { signers: [ed1], activatedAt: T0 });
  const first = statement('succession', ed2, { endorser: ed1, signers: [ed1, ed2], activatedAt: T1 });
  const second = statement('succession', es384, { endorser: ed2, signers: [ed2, es384], activatedAt: T2 });
  const exp = resignedUnder((i) => (i === 0 ? ed1 : ed2));
  const m = exp.exportMetadata;
  delete m.checkpointEvidence;
  m.signingPublicKeys = { [ed1.kid]: ed1.publicKey, [ed2.kid]: ed2.publicKey, [es384.kid]: es384.publicKey };
  m.signingKeyWindows = {
    [ed1.kid]: { activatedAt: ms(T0), retiredAt: null },
    [ed2.kid]: { activatedAt: ms(T1), retiredAt: null },
    [es384.kid]: { activatedAt: ms(T2), retiredAt: null },
  };
  m.anchoredFrom = `sha256:${es384.digest}`;
  m.signingKeyStatements = {
    [ed1.kid]: [published(genesis, '2026-09-01T00:00:00.000100Z')],
    [ed2.kid]: [published(first, '2026-09-02T00:00:00.000100Z')],
    [es384.kid]: [published(second, '2026-09-03T00:00:00.000100Z')],
  };
  return { exp, pin: `sha256:${es384.digest}`, ed1, ed2, es384 };
}

/**
 * A Server that moved from Ed25519 to ES384 and writes under ES384 (the
 * genuine record), and what the holder of database access alone, with no key
 * of the Server's, can make of it: entries re-signed under an attacker's own
 * ES384 key, with or without a forged succession admitting that key, whose
 * Ed25519 endorsement is 64 random bytes and whose own half is valid.
 */
export function es384Forgeries(): {
  genuine: RecordAuditExportInput;
  rows: Record<string, RecordAuditExportInput>;
  pin: string;
  edPin: string;
  ed25519: TestKey;
  es384: TestKey;
  attacker: TestKey;
} {
  const RETIRED = '2026-09-03T00:00:00.000000Z';
  const g = ed25519HistoryEs384Successor({ retiredAt: RETIRED, entriesUnder: 'ES384' });
  const attacker = makeKey('ES384');
  const forger = { ...g.ed25519, opaque: true };
  const forged = statement('succession', attacker, { endorser: forger, signers: [forger, attacker], activatedAt: T1 });
  const meta = g.exp.exportMetadata;
  const rebuild = (exp: RecordAuditExportInput, withSuccession: boolean, extra: Array<{ under: TestKey; st: Stored }> = []): RecordAuditExportInput => {
    const m = exp.exportMetadata;
    for (const k of ['signingKeyWindows', 'signingKeyStatements', 'anchoredFrom'] as const) {
      (m as Record<string, unknown>)[k] = structuredClone((meta as Record<string, unknown>)[k]);
    }
    delete m.checkpointEvidence;
    m.signingPublicKeys = { ...meta.signingPublicKeys, [attacker.kid]: attacker.publicKey };
    m.signingKeyWindows = { ...m.signingKeyWindows, [attacker.kid]: { activatedAt: ms(T1), retiredAt: null } };
    if (withSuccession) {
      m.signingKeyStatements = { ...m.signingKeyStatements, [attacker.kid]: [published(forged, '2026-09-02T00:00:00.000200Z')] };
    }
    const lists = m.signingKeyStatements as Record<string, unknown[]>;
    for (const [i, { under, st }] of extra.entries()) {
      lists[under.kid] = [...lists[under.kid] ?? [], published(st, `2026-09-02T00:00:00.0003${String(i).padStart(2, '0')}Z`)];
    }
    m.totalEntries = exp.entries.length;
    return exp;
  };
  const appended = (): RecordAuditExportInput => {
    const base = load('valid.json');
    const last = structuredClone(base.entries.at(-1)!);
    last.chainPosition = base.entries.length + 1;
    last.createdAt = '2026-12-03T08:11:45.000Z';
    base.entries.push(last);
    return resignedUnder((i) => (i === base.entries.length - 1 ? attacker : g.es384), undefined, base);
  };
  const invented = (): RecordAuditExportInput => {
    const exp = resignedUnder(attacker, (_i, st) => {
      const predicate = st['predicate'] as Record<string, unknown>;
      predicate['payload'] = { ...(predicate['payload'] as Record<string, unknown>), invented: true };
    });
    for (const e of exp.entries) e.payload = { ...(e.payload as Record<string, unknown>), invented: true };
    return exp;
  };
  // Statements that would tie the attacker key to the pinned ES384 key, each
  // with the pinned key's half garbage: another key's valid signature under
  // the pinned kid, 96 zero bytes, or 96 random bytes.
  function garbageHalves(): Record<string, RecordAuditExportInput> {
    const halves: Record<string, Uint8Array | 'wrong'> = { 'a wrong': 'wrong', 'a zero': new Uint8Array(96), 'a random 96-byte': randomBytes(96) };
    const out: Record<string, RecordAuditExportInput> = {};
    for (const [label, half] of Object.entries(halves)) {
      const pinned: TestKey = half === 'wrong' ? { ...attacker, kid: g.es384.kid } : { ...g.es384, signature: half };
      const asEndorser = statement('succession', g.es384, { endorser: attacker, signers: [attacker, pinned], activatedAt: T1 });
      const asSubject = statement('succession', attacker, { endorser: g.es384, signers: [pinned, attacker], activatedAt: T1 });
      out[`the attacker key named endorser of the pinned key, with ${label} pinned half`] = rebuild(resignedUnder(attacker), false, [{ under: g.es384, st: asEndorser }]);
      out[`the attacker key admitted by the pinned key, with ${label} pinned half`] = rebuild(resignedUnder(attacker), false, [{ under: attacker, st: asSubject }]);
    }
    return out;
  }
  return {
    genuine: g.exp,
    rows: {
      'rewritten under the attacker key': rebuild(resignedUnder(attacker), false),
      'rewritten, with a forged succession': rebuild(resignedUnder(attacker), true),
      'an attacker entry appended, with a forged succession': rebuild(appended(), true),
      'one entry rewritten, with a forged succession': rebuild(resignedUnder((i) => (i === 1 ? attacker : g.es384)), true),
      'an invented record, with a forged succession': rebuild(invented(), true),
      ...garbageHalves(),
    },
    pin: g.pin,
    edPin: g.edPin,
    ed25519: g.ed25519,
    es384: g.es384,
    attacker,
  };
}

/** `exp` with its last entry's signature replaced and its hash recomputed. */
export function withLastSignature(exp: RecordAuditExportInput, signature: Uint8Array): RecordAuditExportInput {
  const e = exp.entries.at(-1)!;
  const [prot, unprot, payload] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
  const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, unprot, payload, signature], rfc8949EncodeOptions))]);
  e.integrity.coseSign1 = envelope.toString('base64');
  e.integrity.payloadHash = createHash('sha256').update(envelope).digest('hex');
  return exp;
}

/**
 * The FIPS route: a Server that wrote an Ed25519 history, moved to ES384
 * (a succession both keys sign) and retired the Ed25519 key (a closure the
 * ES384 key signs), and what can be made of it without the Server's keys.
 * `history` is the Ed25519 record, `es384` a record written after the move.
 * Every row is a forgery or an edit; none may read trusted or unanchored
 * under a pin on the ES384 key.
 */
export function fipsRouteRows(): {
  history: ReturnType<typeof ed25519HistoryEs384Successor>;
  es384: ReturnType<typeof ed25519HistoryEs384Successor>;
  rows: Record<string, { exp: RecordAuditExportInput; pins: { es: string; ed: string } }>;
} {
  const RETIRED = '2026-12-04T00:00:00.000000Z';
  const history = ed25519HistoryEs384Successor({ retiredAt: RETIRED });
  const es384 = ed25519HistoryEs384Successor({ retiredAt: '2026-09-03T00:00:00.000000Z', entriesUnder: 'ES384' });
  const copy = (g: typeof history): RecordAuditExportInput => structuredClone(g.exp);
  const pinsOf = (g: typeof history) => ({ es: g.pin, ed: g.edPin });
  // An entry appended under the Ed25519 kid at `createdAt`, its signature 64 random bytes.
  const appended = (g: typeof history, createdAt: string): RecordAuditExportInput => {
    const base = copy(g);
    const last = structuredClone(base.entries.at(-1)!);
    last.chainPosition = base.entries.length + 1;
    last.createdAt = createdAt;
    base.entries.push(last);
    const keyOf = (i: number): TestKey => (i === base.entries.length - 1 ? g.ed25519 : base.entries[i]!.integrity.signingKeyId === g.es384.kid ? g.es384 : g.ed25519);
    const exp = withLastSignature(resignedUnder(keyOf, undefined, base), randomBytes(64));
    exp.exportMetadata.totalEntries = exp.entries.length;
    return exp;
  };
  // A closure of the ES384 key retiring it early, signed only with random
  // bytes under the Ed25519 kid: nothing this host computes stands behind it.
  const forgedClosure = (g: typeof history): RecordAuditExportInput => {
    const exp = copy(g);
    const closure = statement('closure', g.es384, { endorser: { ...g.ed25519, opaque: true }, signers: [{ ...g.ed25519, opaque: true }], activatedAt: T1, retiredAt: '2026-09-02T00:00:01.000000Z', createdAt: '2026-09-02T00:00:02.000000Z' });
    const lists = exp.exportMetadata.signingKeyStatements as Record<string, unknown[]>;
    lists[g.es384.kid] = [...lists[g.es384.kid] ?? [], published(closure, '2026-09-02T00:00:02.000100Z')];
    return exp;
  };
  const rows: Record<string, { exp: RecordAuditExportInput; pins: { es: string; ed: string } }> = {
    'last history entry, all-zero signature': { exp: withLastSignature(copy(history), new Uint8Array(64)), pins: pinsOf(history) },
    ...Object.fromEntries([0, 1, 63, 65, 200].map((n) => [`last history entry, ${n}-byte signature`, { exp: withLastSignature(copy(history), new Uint8Array(n).fill(7)), pins: pinsOf(history) }])),
    'history entry appended after the Ed25519 key retired': { exp: appended(history, '2026-12-05T00:00:00.000Z'), pins: pinsOf(history) },
    'history entry appended inside the window': { exp: appended(history, '2026-12-03T09:00:00.000Z'), pins: pinsOf(history) },
    'Ed25519 entry on the ES384 record, after the Ed25519 key retired': { exp: appended(es384, '2026-12-03T09:00:00.000Z'), pins: pinsOf(es384) },
    'Ed25519 entry on the ES384 record, backdated into the Ed25519 window': { exp: appended(es384, '2026-09-02T12:00:00.000Z'), pins: pinsOf(es384) },
    'forged Ed25519-only closure retiring the ES384 key early': { exp: forgedClosure(es384), pins: pinsOf(es384) },
    'forged Ed25519-only closure on the history': { exp: forgedClosure(history), pins: pinsOf(history) },
  };
  return { history, es384, rows };
}
