/**
 * Vault key statements and the trust walk over them.
 *
 * A vault key is trusted only when signed key statements link it to a key the
 * verifier pinned out of band (`trustAnchors`). The Server's database stores
 * the statements and never vouches for them: anything with write access to it
 * can add a key row and a statement row, and neither makes a
 * key trusted, because every edge below is a signature that writer cannot
 * produce. This is the same walk the Server runs over its own
 * key registry, re-implemented so the verifier has no Server dependency. Where the two could disagree, this one must never trust a key the
 * Server refuses.
 *
 * **Format.** Each statement is one or two COSE_Sign1 (RFC 9052, tag 18) over
 * the SAME deterministic-CBOR (RFC 8949 §4.2.1) payload, protected header
 * `{1: alg, 3: cty, 4: kid}` with `cty` = {@link KEY_STATEMENT_CTY}. The
 * payload is a text-keyed map:
 *
 *   typ        'succession' | 'closure' | 'genesis'
 *   iss        the Server's issuer URL (informational)
 *   subject    { kid, spkiSha256, alg, spki (bstr), activatedAt, retiredAt? }
 *   endorser   { kid, spkiSha256 }            absent on genesis
 *   iat        epoch seconds, informational only, never used for ordering
 *   forced     bool                           closure only
 *
 * `activatedAt` / `retiredAt` are RFC 3339 UTC instants at microsecond
 * precision. A succession is signed by the endorser and then by the subject; a
 * closure by a key other than its subject; a genesis by its subject alone, and
 * it grants no trust.
 *
 * **Write order.** The rule orders statements by the database's write order,
 * `created_at` then the row `id`, never by an instant a statement signs. A
 * dump carries it (`created_at` at milliseconds, then the file's own row
 * order, which the producer writes as `created_at, id`). Every key document
 * (`GET /v1/verification-keys`, `/.well-known/agledger-vault-keys.json`, an
 * export's `exportMetadata.signingKeyStatements`) carries it too, as each
 * statement's `id` and `createdAt` at microseconds, and lists under a trusted
 * key its admission, every later genesis or succession it signed, and its
 * counting closures. A walk over a document therefore dates a window and
 * cuts an edge back as the Server does, except where the document does not
 * carry a key the Server verified a statement with (the endorser of a later
 * succession, the signer of a closure): that statement is
 * KEY_STATEMENT_INVALID or KEY_CLOSURE_INVALID here, the window is wider than
 * the Server's, and the listed `activatedAt` or `retiredAt` reports it as
 * CHAIN_KEY_WINDOW_DRIFT (a listed retirement no counting closure signs, as
 * KEY_CLOSURE_INVALID).
 *
 * A document from a Server that published neither field is ordered by the
 * instant each statement signs (a genesis or succession by
 * `subject.activatedAt`, a closure by `subject.retiredAt`). For an honest
 * document the two orders agree, because the Server signs the instant it
 * writes. What the signed order cannot do is hold a leaked key to the time it
 * actually wrote a statement: a key retired without `forced` whose private
 * half later leaks can date a statement before its retirement. Such a
 * statement is only ever in a document that did not come from the Server. A
 * forced closure voids every edge out of its key whatever the order.
 */
import { STRICT_CBOR_DECODE } from './cbor-strict.js';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import {
  algorithmByName,
  isDataOnlyRerun,
  judgingKeyStatements,
  resolveKeyAlgorithm,
  runtimeCanCompute,
  sha256Hex,
  signatureShape,
  verifySignatureBytes,
  type KeyAlgorithm,
  type Uncomputable,
} from './primitives.js';
import { instantMs, instantUs, rfc3339Ms } from './instant.js';
import { assertKnownOptions } from './options.js';
import type { KeyRegistry, KeyTrustState, VerificationKey } from './chain.js';

/** Content type of a key statement's COSE_Sign1 (protected header label 3). */
export const KEY_STATEMENT_CTY = 'application/vnd.agledger.key-statement+cbor';

export const KEY_STATEMENT_KINDS = ['succession', 'closure', 'genesis'] as const;
export type KeyStatementKind = (typeof KEY_STATEMENT_KINDS)[number];

/**
 * The COSE `alg` a statement signature must carry for its key's algorithm.
 * Exactly one per algorithm, as the Server signs and checks them; the chain
 * envelope's wider acceptance (RFC 9864 fully-specified code points) does not
 * apply to statements.
 */
export const STATEMENT_COSE_ALG: Readonly<Record<string, number>> = Object.freeze({
  Ed25519: -8,
  ES256: -7,
  ES384: -35,
  'ML-DSA-44': -48,
  'ML-DSA-65': -49,
  'ML-DSA-87': -50,
});

const COSE_HEADER_ALG = 1;
const COSE_HEADER_CTY = 3;
const COSE_HEADER_KID = 4;
const COSE_SIGN1_TAG = 18;
const COSE_SIGN1_TAG_PREFIX = 0xd2;
const SIG_STRUCTURE_CONTEXT = 'Signature1';

const HEX64 = /^[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{16}$/;
/** RFC 3339 UTC at microsecond precision, the shape the statements sign. */
const INSTANT_US = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

// --- Inputs ---

/**
 * One key statement as a source carries it. A dump row maps onto it with
 * {@link keyStatementFromDumpRow}; a key document's `statements` with
 * {@link keyStatementsFromVerificationKeys} or
 * {@link keyStatementsFromExport}.
 */
export interface KeyStatementInput {
  /**
   * Row id (the dump's or a key document's `id`), named in findings. Under the
   * write order it breaks a tie between two statements whose `createdAt` are
   * the same microsecond, as the Server's `created_at, id` does.
   */
  id?: string | null;
  /** The source's own `kind` column, bound to the signed `typ`. */
  kind: string;
  /** The key id the source files the statement under, bound to the signed `subject.kid`. */
  subjectKeyId?: string;
  /**
   * The source's `endorser_key_id` column, bound to the signed `endorser.kid`
   * (`null` for a genesis). Omitted when the source carries no such column, as
   * the key documents do not.
   */
  endorserKeyId?: string | null;
  /**
   * Where the statement was read from. `dump`: a row of a dump's
   * `vault_key_statements.ndjson` ({@link keyStatementFromDumpRow} sets it),
   * whose `created_at` the walk holds a distrusted key's statements to, as the
   * Server does. Anything else, absent included, is a key document's (an
   * export's or a supplied `/v1/verification-keys` entry's): its `createdAt`
   * orders it but never keeps an edge out of a distrusted key.
   */
  source?: 'dump' | 'document';
  /** The COSE_Sign1 signatures, base64 or bytes, in signing order. */
  cose: ReadonlyArray<string | Uint8Array>;
  /**
   * The database write time (the dump's `created_at`, a key document's
   * `createdAt`). Give it for every statement or for none: with it the walk
   * applies the write order, without it the signed order (see the module
   * comment). Statements are ordered by it at the precision given, then, for
   * two at the same microsecond, by `id`, and otherwise in input order. Under
   * the write order a statement whose `createdAt` is not a strict RFC 3339
   * instant (a `T`, an offset or `Z`, a real calendar date) cannot be placed,
   * and is KEY_STATEMENT_INVALID (the adapters give `''` for a row or
   * document statement without one).
   */
  createdAt?: string;
}

/**
 * A key the source lists, the walk's fallback for the material of an endorser
 * no statement names as its subject, and the columns the drift check holds
 * against the signed window. Window and status fields are compared only when
 * given.
 */
export interface TrustKeyInput {
  keyId: string;
  /** SPKI DER, base64. */
  publicKey: string;
  algorithm?: string | null;
  status?: 'active' | 'retired' | null;
  activatedAt?: string | null;
  retiredAt?: string | null;
  /**
   * The instant from which the Server's own `VAULT_DISTRUSTED_KEYS` entry
   * makes what the key signs count for nothing, as a key document or an
   * export's `signingKeyWindows` publishes it (RFC 3339 UTC, microsecond
   * precision). It is the source's word and only ever changes how a finding
   * on the listed window is worded: a listed `retiredAt` that equals it,
   * where the walk signs a later retirement or none, names the distrust entry
   * the walk was not given (or says the one it was given disagrees) instead
   * of reading as a rewritten column. It never ends, opens or widens a window,
   * and never clears a finding; only `distrustedKeys` does what an entry does.
   */
  distrustedFrom?: string | null;
  /**
   * Where the key was read from. `dump`: a row of a dump's
   * `vault_signing_keys.ndjson` ({@link trustKeyFromDumpRow} sets it), a
   * registry fact the walk holds a distrusted key to: one no trusted key has
   * retired is KEY_CLOSURE_INVALID. Anything else, absent included, is a key
   * document's listing.
   */
  source?: 'dump' | 'document';
}

/**
 * A key distrusted from outside the database, the verifier-side mirror of the
 * Server's `VAULT_DISTRUSTED_KEYS`. See {@link parseDistrustedKeys}.
 */
export interface DistrustedKey {
  /** Full SHA-256 of the key's SPKI DER, lowercase hex. */
  spkiSha256: string;
  /**
   * RFC 3339 UTC instant at microsecond precision from which what the key
   * signs counts for nothing. Null: the earliest `retiredAt` a counting
   * closure by a key that is not distrusted signs for it, and when there is
   * none the key is trusted for nothing.
   */
  cutoff: string | null;
}

export interface ComputeKeyTrustInput {
  keys: readonly TrustKeyInput[];
  statements: readonly KeyStatementInput[];
  /** `sha256:<64 hex>` SPKI digests pinned out of band. At least one. */
  trustAnchors: readonly string[];
  /** `VAULT_DISTRUSTED_KEYS` entries (strings) or parsed {@link DistrustedKey}s. */
  distrustedKeys?: ReadonlyArray<string | DistrustedKey>;
}

// --- Outputs ---

export type KeyRegistryFindingCode = 'KEY_STATEMENT_INVALID' | 'KEY_CLOSURE_INVALID' | 'CHAIN_KEY_WINDOW_DRIFT';

/** A finding about the key registry itself, not about any chain entry. */
export interface KeyRegistryFinding {
  code: KeyRegistryFindingCode;
  keyId: string | null;
  statementId: string | null;
  detail: string;
}

/**
 * Something the walk did that is not a finding and does not fail a verdict:
 * a statement from a key document signed by a distrusted key that admits
 * nothing here, because the document's write time is the holder's word and is
 * never held against the key's cutoff, though the Server, holding it to the
 * time it was stored, counts it. It still dates windows and cuts edges back.
 * Also a listed key whose `distrustedFrom` differs from the instant the
 * caller's `distrustedKeys` entry gives it, where no finding on its window
 * already says so.
 */
export interface KeyTrustNote {
  keyId: string | null;
  statementId: string | null;
  detail: string;
}

/** What the walk concludes about one key. */
export interface KeyTrustEntry {
  keyId: string;
  spkiSha256: string;
  /** Anchored: reached from `trustAnchors` over edges that count. */
  trusted: boolean;
  /**
   * Reached only through a statement signed under an algorithm this host
   * cannot compute, and the key's own algorithm is one of those. Entries
   * signed by it cannot be verified here, which is not tamper evidence.
   */
  undecided: boolean;
  /** The signed lower edge, or null when no counting statement signs one. */
  activatedAt: string | null;
  /** The signed upper edge, or null when no counting closure signs one. */
  retiredAt: string | null;
  /**
   * The instant from which `distrustedKeys` voids what this key signs, when it
   * ends the key's window before its signed retirement, else null. The key is
   * not retired there: entries written after it fail CHAIN_KEY_EXPIRED as
   * past the distrust cutoff, not as past a retirement.
   */
  distrustCutoff: string | null;
}

export interface KeyTrust {
  /**
   * `written` when every statement carried `createdAt` (a dump, or a key
   * document from a Server that publishes each statement's write time), else
   * `signed` (an older document; see the module comment).
   */
  order: 'written' | 'signed';
  /** The anchors walked from, as `sha256:<hex>`. */
  anchors: string[];
  /** Every key the walk saw, by full SPKI SHA-256 (hex). */
  byDigest: ReadonlyMap<string, KeyTrustEntry>;
  /** SPKI digests of the trusted keys. */
  trusted: ReadonlySet<string>;
  /** SPKI digests of the undecided keys. */
  undecided: ReadonlySet<string>;
  findings: KeyRegistryFinding[];
  /** Each key's counting closures signed by a trusted key, by the key's SPKI digest. */
  closures: ReadonlyMap<string, readonly CountedClosure[]>;
  /** Non-fatal: see {@link KeyTrustNote}. */
  notes: KeyTrustNote[];
  /** ML-DSA keys (`sha256:<hex>`) a trusted classical key handed over to, which the walk did not follow from it. */
  successorPins: string[];
  /**
   * Non-fatal: statements of a dump that a `distrustedKeys` key signed, that
   * count for nothing, and that were stored before a key the walk trusts
   * retired it (its {@link DistrustSpan} `retiredAt`). The distrust entry and
   * that retirement account for them: they are evidence of what the key
   * signed, listed and never a finding. One stored after that retirement, or
   * whose dropping reopens a key, stays a finding. Empty for a key document,
   * whose write times are not held against anything.
   */
  accounted: KeyTrustNote[];
  /** Each `distrustedKeys` key, by full SPKI SHA-256 (hex): see {@link DistrustSpan}. */
  distrustSpans: ReadonlyMap<string, DistrustSpan>;
  /**
   * `dump` when every statement is a dump row (and there is at least one),
   * else `document`. Only a dump's write times are the Server's word, so only
   * a walk over a dump marks the keys `applyKeyTrust` lets a chain entry be
   * accounted for under (see {@link DistrustSpan}).
   */
  source: 'dump' | 'document';
  statements: { total: number; valid: number; invalid: number; unverifiable: number };
}

/** A closure the walk counts, signed by a key it trusts: what a history seal is bound to. */
export interface CountedClosure {
  /** SHA-256 (lowercase hex) of the closure's signed payload bytes. */
  digest: string;
  /** The key that signed it. */
  endorserKeyId: string;
  /** The retirement it signs for its subject. */
  retiredAt: string;
  /** The history seal it names, when it names one. */
  history: { seal: string; root: string; treeSize: number } | null;
}

/**
 * What a `distrustedKeys` entry covers for one key, as the Server's
 * `distrustSpans` gives it. `cutoff`: the instant from which what the key
 * signs counts for nothing (the entry's own, else `retiredAt`; null: trusted
 * for nothing). `retiredAt`: the earliest retirement of the key that a key
 * which is not distrusted signs, reached from the anchors without passing
 * through a distrusted key, each closure's signed `retiredAt` capped at its
 * own write time (null: none). On a dump, what the key signed before
 * `retiredAt` and outside its trust is accounted for, and listed rather than
 * failed; what it signed after `retiredAt` is not.
 */
export interface DistrustSpan {
  cutoff: string | null;
  retiredAt: string | null;
}

// --- Parsing the out-of-band inputs ---

/** The full SHA-256 of a base64 SPKI DER, lowercase hex. */
export function spkiSha256(spkiBase64: string): string {
  return sha256Hex(Buffer.from(spkiBase64, 'base64'));
}

function listOf(raw: string | readonly string[]): string[] {
  return (typeof raw === 'string' ? raw.split(',') : [...raw]).map((p) => {
    if (typeof p !== 'string') throw new TypeError(`expected a string entry (got ${typeof p}).`);
    return p.trim();
  }).filter((p) => p !== '');
}

/**
 * Parse trust anchors: `sha256:<64 hex>` entries, as an array or a comma list
 * (the Server's `VAULT_TRUST_ANCHORS` form). Returns the bare lowercase hex
 * digests. Throws `TypeError` naming any entry in another shape.
 */
export function parseTrustAnchors(raw: string | readonly string[]): string[] {
  const out: string[] = [];
  for (const entry of listOf(raw)) {
    const digest = /^sha256:([0-9a-f]{64})$/.exec(entry.toLowerCase())?.[1];
    if (digest === undefined) {
      throw new TypeError(
        `trustAnchors entry "${entry}" is not sha256:<64 hex>. Each anchor is the full SHA-256 of a vault public key's SPKI DER, `
        + 'taken out of band: the installer prints it, and the Server\'s signing-key-digest.js derives it from the key.',
      );
    }
    if (!out.includes(digest)) out.push(digest);
  }
  return out;
}

/** RFC 3339 with a `Z` or numeric offset and up to microsecond fractions. */
const RFC3339 = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d{1,6}|)(Z|[+-]\d{2}:\d{2})$/;

/**
 * Parse distrusted keys in the Server's `VAULT_DISTRUSTED_KEYS` form, as an
 * array or a comma list: `sha256:<64 hex>`, each optionally `@<RFC 3339
 * instant>`, the instant from which what the key signs counts for nothing.
 * The instant comes back in UTC at microsecond precision. Throws `TypeError`
 * naming any other entry, or a key named twice.
 */
export function parseDistrustedKeys(raw: string | readonly string[]): DistrustedKey[] {
  const out: DistrustedKey[] = [];
  for (const entry of listOf(raw)) {
    const at = entry.indexOf('@');
    const digest = /^sha256:([0-9a-f]{64})$/.exec((at === -1 ? entry : entry.slice(0, at)).toLowerCase())?.[1];
    const instant = at === -1 ? null : RFC3339.exec(entry.slice(at + 1).toUpperCase());
    // Date.parse rolls an impossible date over (February 30 reads as March 2),
    // so the fields must read back as written.
    const fields = instant?.[1] === undefined ? NaN : Date.parse(`${instant[1]}Z`);
    const calendar = instant?.[1] !== undefined && !Number.isNaN(fields) && new Date(fields).toISOString().startsWith(instant[1]);
    const whole = instant && calendar ? Date.parse(`${instant[1]}${instant[3]}`) : NaN;
    if (digest === undefined || (at !== -1 && (instant === null || Number.isNaN(whole)))) {
      throw new TypeError(
        `distrustedKeys entry "${entry}" is not sha256:<64 hex>, optionally followed by @<RFC 3339 instant> `
        + '(2026-09-01T00:00:00Z). Each entry is the full SHA-256 of a vault public key\'s SPKI DER, as in the Server\'s VAULT_DISTRUSTED_KEYS.',
      );
    }
    const cutoff = instant ? `${new Date(whole).toISOString().slice(0, 19)}.${(instant[2] ?? '').slice(1).padEnd(6, '0')}Z` : null;
    if (out.some((d) => d.spkiSha256 === digest)) {
      throw new TypeError(`distrustedKeys names sha256:${digest} twice. Give each key one entry, with the earliest instant it may have leaked.`);
    }
    out.push({ spkiSha256: digest, cutoff });
  }
  return out;
}

/**
 * Throw `TypeError` when a key is pinned and distrusted with no instant, as
 * the Server refuses to boot on that pair (`VaultKeyDistrustedError`): an
 * undated entry withdraws the key from before anything it signed, which
 * leaves a pin nothing to vouch for. A pin beside a dated entry
 * (`sha256:<hex>@<instant>`) is how a leaked key whose history is still
 * needed is kept from signing anything new: the pin vouches for what it
 * stored before the instant. `computeKeyTrust` itself walks any pair as the
 * Server's walk does; a verifier calls this on what its caller passed before
 * it walks.
 */
export function assertNotPinnedAndDistrusted(
  trustAnchors: string | readonly string[] | undefined,
  distrustedKeys: ReadonlyArray<string | DistrustedKey> | undefined,
): void {
  if (trustAnchors === undefined || distrustedKeys === undefined) return;
  const anchors = new Set(parseTrustAnchors(trustAnchors));
  const both = normalizeDistrusted(distrustedKeys).find((d) => d.cutoff === null && anchors.has(d.spkiSha256));
  if (both === undefined) return;
  throw new TypeError(
    `sha256:${both.spkiSha256} is a trust anchor and a distrusted key with no instant, which leaves the pin nothing to vouch for. `
    + 'Give the distrust entry the instant the key leaked (sha256:<hex>@<RFC 3339 instant>, no later than its retirement) and keep the pin, which then vouches for what it signed before that instant only; '
    + 'or, if you vouch for nothing it signed, keep the entry without an instant and drop the pin. The Server refuses to start with the same pair in VAULT_TRUST_ANCHORS and VAULT_DISTRUSTED_KEYS.',
  );
}

function normalizeDistrusted(raw: ReadonlyArray<string | DistrustedKey> | undefined): DistrustedKey[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw new TypeError('distrustedKeys must be an array.');
  const strings = raw.filter((d): d is string => typeof d === 'string');
  const parsed = parseDistrustedKeys(strings);
  const entries: ReadonlyArray<unknown> = raw;
  for (const item of entries) {
    if (typeof item === 'string') continue;
    const d: { spkiSha256?: unknown; cutoff?: unknown } = item !== null && typeof item === 'object' ? item : {};
    const { spkiSha256, cutoff } = d;
    if (typeof spkiSha256 !== 'string' || !HEX64.test(spkiSha256)
      || (cutoff !== null && (typeof cutoff !== 'string' || !INSTANT_US.test(cutoff)))) {
      throw new TypeError('distrustedKeys entry is not { spkiSha256: <64 lowercase hex>, cutoff: <microsecond RFC 3339 UTC instant> | null }.');
    }
    if (parsed.some((p) => p.spkiSha256 === spkiSha256)) {
      throw new TypeError(`distrustedKeys names sha256:${spkiSha256} twice. Give each key one entry, with the earliest instant it may have leaked.`);
    }
    parsed.push({ spkiSha256, cutoff });
  }
  return parsed;
}

// --- Statement decoding and signatures ---

interface KeyRef {
  kid: string;
  spkiSha256: string;
}

interface KeyStatementPayload {
  typ: KeyStatementKind;
  iss: string;
  subject: KeyRef & { alg: string; spki: string; activatedAt: string; retiredAt?: string };
  endorser?: KeyRef;
  iat: number;
  forced?: boolean;
  /** On a closure an ML-DSA key signs over a classical subject: the history seal the same retirement wrote. */
  history?: { seal: string; root: string; treeSize: number };
}

/** A decoded statement-style COSE_Sign1: protected header `{1: alg, 3: cty, 4: kid}`. Internal. */
export interface Sign1 {
  protectedBstr: Uint8Array;
  payloadBstr: Uint8Array;
  signature: Uint8Array;
  alg: number | null;
  cty: unknown;
  kid: string | null;
}

function toBytes(v: unknown): Uint8Array | null {
  if (v instanceof Uint8Array) return v;
  if (typeof v === 'string' && BASE64.test(v)) return new Uint8Array(Buffer.from(v, 'base64'));
  return null;
}

/** Internal: not re-exported from the package. */
export function decodeSign1(raw: unknown): Sign1 | null {
  const bytes = toBytes(raw);
  if (bytes === null || bytes.length === 0 || bytes[0] !== COSE_SIGN1_TAG_PREFIX) return null;
  try {
    const decoded = cborDecode(bytes, {
      ...STRICT_CBOR_DECODE,
      useMaps: true,
      tags: { [COSE_SIGN1_TAG]: (control: () => unknown) => control() },
    }) as unknown;
    if (!Array.isArray(decoded) || decoded.length !== 4) return null;
    const [p, , payload, sig] = decoded as [unknown, unknown, unknown, unknown];
    if (!(p instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(sig instanceof Uint8Array)) return null;
    const header = cborDecode(p, { ...STRICT_CBOR_DECODE, useMaps: true }) as unknown;
    if (!(header instanceof Map)) return null;
    const alg: unknown = header.get(COSE_HEADER_ALG);
    const kid: unknown = header.get(COSE_HEADER_KID);
    return {
      protectedBstr: p,
      payloadBstr: payload,
      signature: sig,
      alg: typeof alg === 'number' ? alg : null,
      cty: header.get(COSE_HEADER_CTY),
      kid: kid instanceof Uint8Array ? Buffer.from(kid).toString('hex') : null,
    };
  } catch {
    return null;
  }
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array)
    ? (v as Record<string, unknown>)
    : null;
}

function readKeyRef(v: unknown): KeyRef | null {
  const r = asRecord(v);
  if (!r) return null;
  const kid = r['kid'];
  const digest = r['spkiSha256'];
  if (typeof kid !== 'string' || !HEX16.test(kid) || typeof digest !== 'string' || !HEX64.test(digest)) return null;
  return { kid, spkiSha256: digest };
}

/**
 * Decode and shape-check payload bytes. Null when anything is missing,
 * mistyped, not canonical, or inconsistent (the subject's digest must be the
 * SHA-256 of the spki it carries, and its kid the first 16 hex of that digest).
 */
function decodeKeyStatementPayload(bytes: Uint8Array): KeyStatementPayload | null {
  let raw: unknown;
  try {
    raw = cborDecode(bytes, { ...STRICT_CBOR_DECODE, useMaps: false });
  } catch {
    return null;
  }
  // Canonical bytes only: two encodings of one payload would carry two digests.
  try {
    if (Buffer.compare(Buffer.from(cborEncode(raw, rfc8949EncodeOptions)), Buffer.from(bytes)) !== 0) return null;
  } catch {
    return null;
  }
  const r = asRecord(raw);
  if (!r) return null;
  const typ = r['typ'];
  if (typeof typ !== 'string' || !(KEY_STATEMENT_KINDS as readonly string[]).includes(typ)) return null;
  const iss = r['iss'];
  const iat = r['iat'];
  if (typeof iss !== 'string' || typeof iat !== 'number' || !Number.isInteger(iat)) return null;
  const s = asRecord(r['subject']);
  if (!s) return null;
  const ref = readKeyRef(s);
  const spki = s['spki'];
  const alg = s['alg'];
  const activatedAt = s['activatedAt'];
  const retiredAt = s['retiredAt'];
  if (!ref || !(spki instanceof Uint8Array) || typeof alg !== 'string' || typeof activatedAt !== 'string' || !INSTANT_US.test(activatedAt)) return null;
  if (retiredAt !== undefined && (typeof retiredAt !== 'string' || !INSTANT_US.test(retiredAt))) return null;
  if (sha256Hex(spki) !== ref.spkiSha256 || ref.kid !== ref.spkiSha256.slice(0, 16)) return null;
  const payload: KeyStatementPayload = {
    typ: typ as KeyStatementKind,
    iss,
    iat,
    subject: {
      ...ref,
      alg,
      spki: Buffer.from(spki).toString('base64'),
      activatedAt,
      ...(retiredAt !== undefined ? { retiredAt } : {}),
    },
  };
  if (r['endorser'] !== undefined) {
    const e = readKeyRef(r['endorser']);
    if (!e) return null;
    payload.endorser = e;
  }
  if (r['forced'] !== undefined) {
    if (typeof r['forced'] !== 'boolean') return null;
    payload.forced = r['forced'];
  }
  if (r['history'] !== undefined) {
    const h = asRecord(r['history']);
    const seal = h?.['seal'];
    const root = h?.['root'];
    const treeSize = h?.['treeSize'];
    if (!h || typ !== 'closure' || typeof seal !== 'string' || !(root instanceof Uint8Array) || root.length !== 32
      || typeof treeSize !== 'number' || !Number.isSafeInteger(treeSize) || treeSize < 0 || Object.keys(h).length !== 3) return null;
    payload.history = { seal, root: Buffer.from(root).toString('hex'), treeSize };
  }
  return payload;
}

/** Internal: not re-exported from the package. */
export function sigStructure(protectedBstr: Uint8Array, payloadBstr: Uint8Array): Uint8Array {
  return cborEncode([SIG_STRUCTURE_CONTEXT, protectedBstr, new Uint8Array(0), payloadBstr], rfc8949EncodeOptions);
}

/** `refused`: on an `unsupported` key, the algorithm this host refused, for the checks that need no computation. */
type KeyMaterial = { spki: string; alg: KeyAlgorithm | 'unsupported' | 'invalid'; refused?: KeyAlgorithm };

/** Whether a key (base64 SPKI DER) is an ML-DSA key. */
export function isPostQuantumKey(spkiBase64: string): boolean {
  const resolved = resolveKeyAlgorithm(spkiBase64);
  return typeof resolved === 'object' && resolved.name.startsWith('ML-DSA');
}

/** The statement algorithm the key material commits to, when it is one statements are signed under. */
function statementAlgorithmOf(spki: string): KeyAlgorithm | null {
  const resolved = resolveKeyAlgorithm(spki);
  return typeof resolved === 'object' && STATEMENT_COSE_ALG[resolved.name] !== undefined ? resolved : null;
}

/**
 * The algorithm to verify a key's signatures under. The key material decides
 * wherever it parses; `strict` is for a statement's own subject, whose signed
 * `alg` must then agree with it. An endorser's declared algorithm comes from
 * wherever its key was found and is consulted only when the material does not
 * parse (an Ed25519 key on a FIPS host). A host that cannot compute the
 * algorithm makes the key `unsupported`, never `invalid`.
 */
function materialFor(spki: string, declared: string | null, strict = false): KeyMaterial {
  const derived = statementAlgorithmOf(spki);
  if (derived) {
    if (strict && declared !== derived.name) return { spki, alg: 'invalid' };
    return runtimeCanCompute(derived) ? { spki, alg: derived } : { spki, alg: 'unsupported', refused: derived };
  }
  const named = declared !== null ? algorithmByName(declared) : null;
  if (named && STATEMENT_COSE_ALG[named.name] !== undefined && !runtimeCanCompute(named)) return { spki, alg: 'unsupported', refused: named };
  return { spki, alg: 'invalid' };
}

function checkSignature(sign1: Sign1, key: KeyMaterial, expectKid: string): 'ok' | 'bad' | 'unsupported' {
  if (key.alg === 'invalid') return 'bad';
  // Checks that need no computation run before the host's capability is
  // asked, so a malformed half reads `bad` on every host.
  const alg = key.alg === 'unsupported' ? key.refused : key.alg;
  if (alg !== undefined) {
    if (sign1.cty !== KEY_STATEMENT_CTY || sign1.kid !== expectKid || sign1.alg !== STATEMENT_COSE_ALG[alg.name]) return 'bad';
    if (signatureShape(alg, sign1.signature) !== 'signature') return 'bad';
  }
  if (key.alg === 'unsupported') return 'unsupported';
  return verifySignatureBytes(key.spki, sigStructure(sign1.protectedBstr, sign1.payloadBstr), sign1.signature) ? 'ok' : 'bad';
}

/** How one statement fared against its own bytes and the keys it names. */
interface CheckedKeyStatement {
  input: KeyStatementInput;
  id: string | null;
  /** `valid`: every signature verifies. `unverifiable`: one is under an algorithm this host cannot compute. */
  verdict: 'valid' | 'invalid' | 'unverifiable';
  detail: string | null;
  payload: KeyStatementPayload | null;
  /** SHA-256 of the signed payload bytes, once they decode as a statement. */
  digest: string | null;
  /** The subject's own signature verified here (a genesis, or a succession's second half). */
  subjectSigned: boolean;
  /** The endorser's signature verified here. */
  endorserSigned: boolean;
}

function checkKeyStatement(
  input: KeyStatementInput,
  keyByDigest: ReadonlyMap<string, { spki: string; alg: string | null }>,
): CheckedKeyStatement {
  const id = input.id ?? null;
  let digest: string | null = null;
  const invalid = (detail: string, payload: KeyStatementPayload | null = null): CheckedKeyStatement =>
    ({ input, id, verdict: 'invalid', detail, payload, digest: payload === null ? null : digest, subjectSigned: false, endorserSigned: false });
  const cose: readonly unknown[] = Array.isArray(input.cose) ? input.cose : [];
  const sigs = cose.map((b) => decodeSign1(b));
  if (sigs.length === 0 || sigs.some((s) => s === null)) return invalid('a signature does not decode as a tagged COSE_Sign1');
  const parts = sigs.filter((x): x is Sign1 => x !== null);
  const first = parts[0];
  if (!parts.every((p) => Buffer.from(p.payloadBstr).equals(Buffer.from(first.payloadBstr)))) {
    return invalid('the signatures do not cover the same payload');
  }
  const payload = decodeKeyStatementPayload(first.payloadBstr);
  if (!payload) return invalid('the payload does not decode as a key statement');
  digest = sha256Hex(first.payloadBstr);
  if (payload.typ !== input.kind
    || (input.subjectKeyId !== undefined && payload.subject.kid !== input.subjectKeyId)
    || (input.endorserKeyId !== undefined && (payload.endorser?.kid ?? null) !== input.endorserKeyId)) {
    return invalid('the row columns disagree with the signed payload', payload);
  }
  const subject = materialFor(payload.subject.spki, payload.subject.alg, true);
  const endorserRef = payload.endorser ?? null;
  let endorser: KeyMaterial | null = null;
  if (endorserRef) {
    const known = keyByDigest.get(endorserRef.spkiSha256);
    if (!known) return invalid('the endorser key is unknown to the registry and to every statement', payload);
    if (endorserRef.kid !== endorserRef.spkiSha256.slice(0, 16)) return invalid('the endorser kid is not its key fingerprint', payload);
    endorser = materialFor(known.spki, known.alg);
  }

  const expected: Array<{ key: KeyMaterial; kid: string }> = [];
  switch (payload.typ) {
    case 'genesis':
      if (endorserRef) return invalid('a genesis names an endorser', payload);
      expected.push({ key: subject, kid: payload.subject.kid });
      break;
    case 'succession':
      if (!endorser || !endorserRef) return invalid('a succession names no endorser', payload);
      if (endorserRef.spkiSha256 === payload.subject.spkiSha256) return invalid('a succession endorses its own key', payload);
      expected.push({ key: endorser, kid: endorserRef.kid }, { key: subject, kid: payload.subject.kid });
      break;
    case 'closure':
      if (!endorser || !endorserRef) return invalid('a closure names no signer', payload);
      if (endorserRef.spkiSha256 === payload.subject.spkiSha256) return invalid('a closure is signed by the key it closes', payload);
      if (payload.subject.retiredAt === undefined || payload.forced === undefined) {
        return invalid('a closure carries no retiredAt or forced', payload);
      }
      expected.push({ key: endorser, kid: endorserRef.kid });
      break;
  }
  if (payload.typ !== 'closure' && payload.forced !== undefined) return invalid('only a closure carries forced', payload);
  if (parts.length !== expected.length) {
    return invalid(`a ${payload.typ} carries ${expected.length} signature(s), this one carries ${parts.length}`, payload);
  }
  let unsupported = false;
  let subjectSigned = false;
  let endorserSigned = false;
  for (const [i, want] of expected.entries()) {
    const outcome = checkSignature(parts[i], want.key, want.kid);
    if (outcome === 'bad') return invalid(`signature ${i + 1} does not verify under the key it names`, payload);
    if (outcome === 'unsupported') unsupported = true;
    const bySubject = payload.typ === 'genesis' || (payload.typ === 'succession' && i === 1);
    if (outcome === 'ok' && bySubject) subjectSigned = true;
    if (outcome === 'ok' && !bySubject) endorserSigned = true;
  }
  return { input, id, verdict: unsupported ? 'unverifiable' : 'valid', detail: null, payload, digest, subjectSigned, endorserSigned };
}

// --- The walk ---

/** A statement whose signatures did not fail, with its place in write order. */
interface Statement {
  check: CheckedKeyStatement;
  payload: KeyStatementPayload;
  subject: string;
  endorser: string | null;
  /** Position in write order (total: ties keep input order). */
  at: number;
  /** When it was stored, in ms: `createdAt`, or under the signed order the instant it signs. */
  storedMs: number;
  /**
   * Under the write order, `createdAt` in microseconds and whether it carried
   * them (a key document) or only milliseconds (a dump); null under the
   * signed order, where nothing says when a statement was stored.
   */
  written: { us: number; micro: boolean } | null;
}

/** One way trust flows: `from` vouches for `to` through statement `via`. */
interface Edge {
  from: string;
  to: string;
  via: Statement;
  /** A backward half pass 2 takes: the subject's sole admission. Pass 1 takes every backward half. */
  counts: boolean;
}

function reach(anchors: ReadonlySet<string>, edges: readonly Edge[]): Set<string> {
  const out = new Set(anchors);
  for (let grew = true; grew;) {
    grew = false;
    for (const e of edges) {
      if (out.has(e.from) && !out.has(e.to)) {
        out.add(e.to);
        grew = true;
      }
    }
  }
  return out;
}

/** A microsecond count as the RFC 3339 UTC instant the statements sign. */
function instantOfUs(us: number): string {
  const ms = Math.floor(us / 1000);
  return `${new Date(ms).toISOString().slice(0, 23)}${String(us - ms * 1000).padStart(3, '0')}Z`;
}

/**
 * Whether an instant a statement signs is later than when it was stored, at
 * the precision its write time carries: a dump's millisecond `created_at`
 * hides the microseconds, so an instant in the same millisecond is not later.
 * False under the signed order, where nothing says when it was stored.
 */
function signedAfterWrite(signed: string, s: { written: { us: number; micro: boolean } | null; storedMs: number }): boolean {
  if (s.written === null) return false;
  const at = instantUs(signed).us;
  return s.written.micro ? at > s.written.us : Math.floor(at / 1000) > s.storedMs;
}

/** The earlier of an instant a statement signs and its write time (see {@link signedAfterWrite}). */
function notAfterWrite(signed: string, s: { written: { us: number; micro: boolean } | null; storedMs: number }): string {
  if (s.written === null || !signedAfterWrite(signed, s)) return signed;
  return instantOfUs(s.written.micro ? s.written.us : s.storedMs * 1000);
}

/** The instant a statement signs, which orders it when the source carries no write time. */
function signedInstantOf(c: CheckedKeyStatement): string | null {
  if (c.payload === null) return null;
  return c.payload.typ === 'closure' ? c.payload.subject.retiredAt ?? null : c.payload.subject.activatedAt;
}

/**
 * Walk the key statements from `trustAnchors` and decide which keys are
 * trusted and what window each carries. Two passes, no fixpoint:
 *
 *  1. Reach every key from the anchors over every edge, ignoring closures.
 *  2. Apply every closure whose signer pass 1 reaches: a key's window ends at
 *     the earliest `retiredAt` among them, a forced one voids every edge out
 *     of the key, forward and back, and any edge out of the key stored after
 *     its first such closure is void.
 *  3. Reach again without the void edges, taking a key's edge back only
 *     through its sole admission. That set is the trusted set.
 *
 * The edges: a succession E->K links E forward to K and K back to E. A key's
 * admission is the first genesis or succession naming it; pass 3 takes K's
 * edge back only when the succession is K's admission and K has exactly one.
 *
 * Closures only remove edges and shorten windows, so a closure signed by a
 * leaked key is at worst a denial of service, never a key trusted that was
 * not before. A distrusted key is the one thing that makes a closure stop
 * counting: what it stores at or after its cutoff counts for nothing.
 *
 * Throws `TypeError` on malformed anchors or distrusted keys, on no anchors
 * at all, and when some statements carry `createdAt` and others do not.
 */
export function computeKeyTrust(input: ComputeKeyTrustInput): KeyTrust {
  // Every statement signature is judged in here, so a counterfactual rerun
  // that assumes no key statement reads each one as this host does.
  return judgingKeyStatements(() => computeKeyTrustOnHost(input));
}

function computeKeyTrustOnHost(input: ComputeKeyTrustInput): KeyTrust {
  assertKnownOptions('computeKeyTrust', input, ['keys', 'statements', 'trustAnchors', 'distrustedKeys'] satisfies ReadonlyArray<keyof ComputeKeyTrustInput>);
  const anchorDigests = parseTrustAnchors(input.trustAnchors);
  if (anchorDigests.length === 0) {
    throw new TypeError('computeKeyTrust needs at least one trust anchor (sha256:<64 hex>). With none, no key can be trusted.');
  }
  const anchors = new Set(anchorDigests);
  const distrustedKeys = normalizeDistrusted(input.distrustedKeys);
  // Checked through `unknown` copies so the guard does not retype `input.statements` and `input.keys` as `any[]`.
  const rawStatements: unknown = input.statements;
  const rawKeys: unknown = input.keys;
  if (!Array.isArray(rawStatements) || !Array.isArray(rawKeys)) {
    throw new TypeError('computeKeyTrust takes arrays of keys and statements.');
  }

  const withTime = input.statements.filter((s) => typeof s.createdAt === 'string').length;
  if (withTime !== 0 && withTime !== input.statements.length) {
    throw new TypeError('Key statements must all carry createdAt (a dump) or none (a key document); this input mixes them.');
  }
  // A listed key with no key material (a dump row whose public_key was nulled)
  // vouches for nothing and is no endorser's fallback.
  const listedKeys = input.keys.filter((k) => typeof k.publicKey === 'string' && k.publicKey !== '');
  const order: KeyTrust['order'] = input.statements.length > 0 && withTime === input.statements.length ? 'written' : 'signed';
  // One stored row, read from two sources (an export and a key document), is
  // one statement. With no write time and no row id, two identical
  // statements are one; with them, a row is its id and write time, and a copy
  // of a row under another id is a second row, as the Server reads it.
  const seen = new Set<string>();
  const statementInputs = input.statements.filter((s) => {
    const cose: readonly unknown[] = Array.isArray(s.cose) ? s.cose : [];
    const bytes = cose.map((c) => {
      const b = toBytes(c);
      return b === null ? `?${String(c)}` : Buffer.from(b).toString('base64');
    }).join('|');
    if (order === 'written' && typeof s.id !== 'string') return true;
    // The same row however its time and id are spelled: `Z` or `+00:00`, a
    // uuid in either case.
    const at = instantUs(s.createdAt ?? '');
    const key = order === 'written' && typeof s.id === 'string' ? JSON.stringify([s.id.toLowerCase(), Number.isNaN(at.us) ? s.createdAt : at.us, bytes]) : bytes;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  const findings: KeyRegistryFinding[] = [];
  // An endorser's key material, by digest. A statement's subject SPKI is bound
  // to its digest by the payload check and its algorithm is signed, so it is
  // taken first; a listed key is the fallback for a key no statement names as
  // its subject (one anchored only by a pin). The listed algorithm is the
  // source's word, and a statement never turns invalid because it was rewritten.
  const keyByDigest = new Map<string, { spki: string; alg: string | null }>();
  for (const st of statementInputs) {
    const sign1 = Array.isArray(st.cose) && st.cose.length > 0 ? decodeSign1(st.cose[0]) : null;
    const payload = sign1 ? decodeKeyStatementPayload(sign1.payloadBstr) : null;
    if (payload && !keyByDigest.has(payload.subject.spkiSha256)) {
      keyByDigest.set(payload.subject.spkiSha256, { spki: payload.subject.spki, alg: payload.subject.alg });
    }
  }
  for (const key of listedKeys) {
    const digest = spkiSha256(key.publicKey);
    if (!keyByDigest.has(digest)) keyByDigest.set(digest, { spki: key.publicKey, alg: typeof key.algorithm === 'string' ? key.algorithm : null });
  }

  // Under the write order a statement with no write time cannot be placed:
  // the Server writes one on every row, so it was edited, and it admits nothing.
  const checked = statementInputs.map((st) => {
    const c = checkKeyStatement(st, keyByDigest);
    if (order !== 'written' || !Number.isNaN(rfc3339Ms(st.createdAt ?? ''))) return c;
    return { ...c, verdict: 'invalid' as const, detail: 'the row has no parseable created_at to order it by' };
  });
  // Under the write order: `createdAt` at the precision given, then `id` for
  // two stored in the same microsecond (the Server's `created_at, id`), then
  // input order, which a dump writes as `created_at, id` at the microseconds
  // its milliseconds hide.
  type Placed = { c: CheckedKeyStatement; i: number; k: number | string; micro: boolean; r: number };
  const place = (c: CheckedKeyStatement, i: number): Placed => {
    if (order === 'written') {
      const at = instantUs(c.input.createdAt ?? '');
      return { c, i, k: Number.isNaN(at.us) ? Number.POSITIVE_INFINITY : at.us, micro: at.micro, r: 0 };
    }
    return { c, i, k: signedInstantOf(c) ?? '￿', micro: false, r: closureLast(c) };
  };
  const tieById = (a: Placed, b: Placed): number => {
    const x = a.c.input.id;
    const y = b.c.input.id;
    if (!a.micro || !b.micro || typeof x !== 'string' || typeof y !== 'string') return 0;
    const [lx, ly] = [x.toLowerCase(), y.toLowerCase()];
    return lx < ly ? -1 : lx > ly ? 1 : 0;
  };
  // Under the signed order a closure sorts after every admission that signs
  // the same instant, whatever order the document lists them in. A rotation
  // signs the successor's activatedAt and the predecessor's retiredAt as one
  // instant, and the Server writes the succession first. This lets no
  // statement past a closure that the order did not already let through: the
  // closure still voids every edge its key signs at any later instant, a
  // forced one or a distrusted key voids them all, and a document that did
  // not come from the Server could list the succession first anyway.
  const closureLast = (c: CheckedKeyStatement): number => (order === 'signed' && c.payload?.typ === 'closure' ? 1 : 0);
  // A dump row whose signed payload an earlier row already carries says
  // nothing new: a copy of a row (anything with write access to the database
  // can write one), or the same payload signed again. Only the first, in
  // write order, takes part, as the Server reads it; the database stamps the
  // write time, so a copy always lands after what it copies. A key document's
  // write time is its holder's word, so there a copy dated earlier would push
  // the published statement aside: on a document a copy stays a second
  // statement, which only ever narrows trust, and the Server publishes none.
  const seenPayload = new Set<string>();
  const inWriteOrder: Statement[] = checked
    .map(place)
    .sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : a.r - b.r || tieById(a, b) || a.i - b.i))
    .filter(({ c }) => {
      if (c.verdict === 'invalid' || c.payload === null || c.digest === null || c.input.source !== 'dump') return true;
      if (seenPayload.has(c.digest)) return false;
      seenPayload.add(c.digest);
      return true;
    })
    .flatMap(({ c, k, micro }, at) => c.verdict === 'invalid' || c.payload === null ? [] : [{
      check: c,
      payload: c.payload,
      subject: c.payload.subject.spkiSha256,
      endorser: c.payload.endorser?.spkiSha256 ?? null,
      at,
      storedMs: typeof k === 'number' ? rfc3339Ms(c.input.createdAt ?? '') : instantMs(k),
      written: typeof k === 'number' ? { us: k, micro } : null,
    }]);
  const valid = inWriteOrder.filter((s) => s.check.verdict === 'valid');

  // Each key's admission: the first genesis or succession naming it, over
  // every statement whose signatures did not fail. A second admission is its
  // private half in someone else's hands, so the edge back from a key runs
  // only while it has exactly one, and its window opens at the latest
  // instant any of them signs.
  const admissions = new Map<string, Statement>();
  const admittedTwice = new Set<string>();
  const activatedAt = new Map<string, string>();
  for (const s of inWriteOrder) {
    if (s.payload.typ === 'closure') continue;
    if (admissions.has(s.subject)) admittedTwice.add(s.subject);
    else admissions.set(s.subject, s);
    const signed = s.payload.subject.activatedAt;
    if (s.check.verdict === 'valid' && (activatedAt.get(s.subject) ?? signed) <= signed) activatedAt.set(s.subject, signed);
  }

  // An ML-DSA key is reached only through an ML-DSA signature. A succession's
  // forward edge is carried by the endorser's half and its edge back by the
  // subject's half, so a classical endorser never admits an ML-DSA subject,
  // while an ML-DSA subject still reaches its classical predecessor through
  // its own half. What a classical key signs is forgeable by whoever breaks
  // the classical algorithm; this keeps that from ever conferring trust on a
  // key whose own signatures are not.
  const postQuantum = (digest: string): boolean => {
    const known = keyByDigest.get(digest);
    return known !== undefined && isPostQuantumKey(known.spki);
  };
  const carries = (from: string, to: string): boolean => !postQuantum(to) || postQuantum(from);
  const edgesOf = (s: Statement): Edge[] => {
    const e = s.endorser;
    if (e === null || s.payload.typ !== 'succession') return [];
    return [
      ...(carries(e, s.subject) ? [{ from: e, to: s.subject, via: s, counts: true }] : []),
      ...(carries(s.subject, e) ? [{ from: s.subject, to: e, via: s, counts: admissions.get(s.subject) === s && !admittedTwice.has(s.subject) }] : []),
    ];
  };
  // In a rerun that assumes only refused signatures over data, a statement
  // with a half this host refused still carries the edges whose own half this
  // host computed and found valid; nothing is assumed about the refused half.
  // Every check that needs no computation passed (or the statement would be
  // invalid), `carries` still holds, and `reach` follows such an edge only
  // out of a key already trusted. So a Server's ES384 key, pinned, reaches the
  // Ed25519 key it succeeded through its own half of the succession, while a
  // forged succession into another key, carried only by its refused Ed25519
  // half, admits nothing.
  const computedHalf = (edge: Edge): boolean =>
    edge.from === edge.via.endorser ? edge.via.check.endorserSigned : edge.via.check.subjectSigned;
  const partlyComputed = isDataOnlyRerun()
    ? inWriteOrder.filter((s) => s.check.verdict === 'unverifiable').flatMap(edgesOf).filter(computedHalf)
    : [];
  const edges = [...valid.flatMap(edgesOf), ...partlyComputed];

  // Distrusted keys and the instant each one's statements stop counting from.
  const distrust = new Set(distrustedKeys.map((d) => d.spkiSha256));
  const cutoffs = new Map<string, { at: number; instant: string } | null>();
  const distrustSpans = new Map<string, DistrustSpan>();
  if (distrust.size > 0) {
    const clear = reach(anchors, edges.filter((e) => !distrust.has(e.from)));
    for (const d of distrustedKeys) {
      // The retirement a key the walk still trusts signed for it, no later
      // than that closure's own write time: a retirement dated ahead must not
      // stretch what the entry accounts for.
      let retiredBy: string | null = null;
      for (const s of valid) {
        if (s.subject !== d.spkiSha256 || s.payload.typ !== 'closure') continue;
        const by = s.endorser;
        const signed = s.payload.subject.retiredAt;
        if (by === null || distrust.has(by) || !clear.has(by) || signed === undefined) continue;
        const retiredAt = notAfterWrite(signed, s);
        if (retiredBy === null || retiredAt < retiredBy) retiredBy = retiredAt;
      }
      const instant = d.cutoff ?? retiredBy;
      cutoffs.set(d.spkiSha256, instant === null ? null : { at: instantMs(instant), instant });
      distrustSpans.set(d.spkiSha256, { cutoff: instant, retiredAt: retiredBy });
    }
  }
  /**
   * A dump statement a distrusted key signed and stored before a key the walk
   * still trusts retired it: the distrust entry and that retirement account
   * for it.
   */
  const accountedFor = (s: Statement, signer: string): boolean => {
    const retiredAt = distrustSpans.get(signer)?.retiredAt ?? null;
    return retiredAt !== null && s.check.input.source === 'dump' && s.written !== null && s.storedMs < instantMs(retiredAt);
  };
  /**
   * Signed by a distrusted key at or after its cutoff: counts for nothing.
   * Only a dump row's write time is held against the cutoff, and only as far
   * as the dump came from the Server. A key document's `createdAt` is the
   * word of whoever holds the file, and under the signed order the instant a
   * statement signs is the leaked key's own word. So for any statement that
   * is not a dump row, every edge out of a distrusted key is void whatever
   * time it carries, and every closure it signed still counts: dropping an
   * edge or keeping a closure only ever takes trust away. Narrower than the
   * Server, never wider. The write order still orders such statements.
   */
  const distrusted = (s: Statement, signer: string | null): boolean => {
    if (signer === null || !cutoffs.has(signer)) return false;
    if (order === 'signed' || s.check.input.source !== 'dump') return s.payload.typ !== 'closure';
    const cutoff = cutoffs.get(signer);
    return cutoff === null || cutoff === undefined || s.storedMs >= cutoff.at;
  };

  /**
   * What the Server would void: signed by a distrusted key with no cutoff, or
   * stored at or after its cutoff. On a key document the stored time is the
   * holder's word, so this decides only whether voiding it is a finding.
   */
  const voidedByStoredTime = (s: Statement, signer: string): boolean => {
    const cutoff = cutoffs.get(signer);
    return cutoff === null || cutoff === undefined || (order === 'written' && s.storedMs >= cutoff.at);
  };
  const notes: KeyTrustNote[] = [];
  const successorPins = new Set<string>();
  const accounted: KeyTrustNote[] = [];

  // Pass 1, then the closures it lets count.
  const pass1 = reach(anchors, edges.filter((e) => !distrusted(e.via, e.from)));
  const counting = valid.filter((s) => s.payload.typ === 'closure' && s.endorser !== null
    && pass1.has(s.endorser) && !distrusted(s, s.endorser));
  const closedAt = new Map<string, number>();
  const closedWindow = new Map<string, string>();
  const forced = new Set<string>();
  const closuresOf = new Map<string, Statement[]>();
  for (const c of counting) {
    closuresOf.set(c.subject, [...closuresOf.get(c.subject) ?? [], c]);
    if (!closedAt.has(c.subject)) closedAt.set(c.subject, c.at);
    const retiredAt = c.payload.subject.retiredAt;
    if (retiredAt !== undefined && (closedWindow.get(c.subject) ?? retiredAt) >= retiredAt) closedWindow.set(c.subject, retiredAt);
    if (c.payload.forced === true) forced.add(c.subject);
  }
  const voided = (edge: Edge): boolean => {
    if (!edge.counts || forced.has(edge.from) || distrusted(edge.via, edge.from)) return true;
    const closed = closedAt.get(edge.from);
    return closed !== undefined && edge.via.at > closed;
  };

  // Pass 2: the trusted set.
  const trusted = reach(anchors, edges.filter((e) => !voided(e)));
  const untrusted = [...cutoffs].filter(([, c]) => c === null).map(([d]) => d);
  for (const d of untrusted) trusted.delete(d);
  // What a distrust entry accounts for is bounded only by a retirement a key
  // the walk trusts signed. Bounded by any key reached without a distrusted
  // key, a forced closure's cut-off keys included, a key cut off from a
  // leaked one could retire a distrusted key it also holds and have what that
  // key forged read as accounted for. Only a signer the walk trusts and
  // reaches without a distrusted key bounds it, as in the Server; the cutoff
  // a bound gives an undated entry comes from the reach alone.
  const clearOfDistrust = reach(anchors, edges.filter((e) => !distrust.has(e.from)));
  for (const [d, span] of distrustSpans) {
    let retiredBy: string | null = null;
    for (const s of valid) {
      if (s.subject !== d || s.payload.typ !== 'closure' || s.endorser === null || distrust.has(s.endorser)
        || !clearOfDistrust.has(s.endorser) || !trusted.has(s.endorser)) continue;
      const signedRetiredAt = s.payload.subject.retiredAt;
      if (signedRetiredAt === undefined) continue;
      const retiredAt = notAfterWrite(signedRetiredAt, s);
      if (retiredBy === null || retiredAt < retiredBy) retiredBy = retiredAt;
    }
    distrustSpans.set(d, { cutoff: span.cutoff, retiredAt: retiredBy });
  }

  // Keys this host cannot decide: reached only through a statement signed
  // under an algorithm it cannot compute, and of such an algorithm themselves.
  // A key it can compute, reached only through a half it cannot check, is
  // reached through bytes anyone with database access writes as easily as the
  // Server: it is unanchored.
  const undecided = new Set<string>();
  // The undecided keys one step from the trusted set, through the half of the
  // statement this host verified. Past that step every signature on the path
  // is one anything with database access could have written, so nothing
  // further is vouched for. The Server publishes these with their admission.
  const vouched = new Set<string>();
  const unverifiable = inWriteOrder.filter((s) => s.check.verdict === 'unverifiable');
  if (unverifiable.length > 0) {
    const all = [...edges, ...unverifiable.flatMap(edgesOf)].filter((e) => !voided(e));
    for (const d of reach(anchors, all)) if (!trusted.has(d)) undecided.add(d);
    for (const edge of unverifiable.flatMap(edgesOf)) {
      if (!trusted.has(edge.from) || voided(edge) || trusted.has(edge.to)) continue;
      const forward = edge.from === edge.via.endorser;
      if (forward ? edge.via.check.endorserSigned : edge.via.check.subjectSigned) vouched.add(edge.to);
    }
    for (const d of vouched) undecided.add(d);
    for (const d of untrusted) undecided.delete(d);
    for (const d of undecided) {
      const known = keyByDigest.get(d);
      if (!known || materialFor(known.spki, known.alg).alg !== 'unsupported') {
        undecided.delete(d);
        vouched.delete(d);
      }
    }
  }

  // Each trusted key's window. It opens at the latest `activatedAt` its
  // verified admissions sign, so a statement added later only narrows it.
  const byDigest = new Map<string, KeyTrustEntry>();
  const entryFor = (digest: string): KeyTrustEntry => {
    const existing = byDigest.get(digest);
    if (existing) return existing;
    const created: KeyTrustEntry = {
      keyId: digest.slice(0, 16), spkiSha256: digest, trusted: trusted.has(digest), undecided: undecided.has(digest), activatedAt: null, retiredAt: null, distrustCutoff: null,
    };
    byDigest.set(digest, created);
    return created;
  };
  for (const key of listedKeys) entryFor(spkiSha256(key.publicKey));
  for (const d of undecided) entryFor(d);
  for (const d of trusted) {
    const entry = entryFor(d);
    entry.activatedAt = activatedAt.get(d) ?? null;
    entry.retiredAt = closedWindow.get(d) ?? null;
    const cutoff = cutoffs.get(d)?.instant;
    if (cutoff !== undefined && (entry.retiredAt === null || cutoff < entry.retiredAt)) entry.distrustCutoff = cutoff;
  }

  // Findings on statements.
  const finding = (code: KeyRegistryFindingCode, s: Statement, detail: string) =>
    findings.push({ code, keyId: s.payload.subject.kid, statementId: s.check.id, detail });
  for (const c of checked) {
    if (c.verdict === 'invalid') {
      findings.push({
        code: 'KEY_STATEMENT_INVALID',
        keyId: c.payload?.subject.kid ?? c.input.subjectKeyId ?? null,
        statementId: c.id,
        detail: c.detail ?? 'invalid',
      });
    }
  }
  // The earliest activation any admission signs for a key: a later admission
  // (the key's own half, leaked) can move the window's lower edge, and must not
  // make an honest closure read as dated before it.
  const firstActivation = new Map<string, string>();
  for (const s of valid) {
    if (s.payload.typ === 'closure') continue;
    const from = s.payload.subject.activatedAt;
    if ((firstActivation.get(s.subject) ?? from) >= from) firstActivation.set(s.subject, from);
  }
  /** What to tell an auditor who holds no other evidence of a key leaking: pin it if honest, never once it is distrusted. */
  const pinRemedy = (e: string, by: string): string => (cutoffs.has(e)
    ? ''
    : ` If ${by} is honest, pin sha256:${e} in trustAnchors (VAULT_TRUST_ANCHORS on the Server, which publishes it).`);
  for (const s of valid) {
    const e = s.endorser;
    const by = s.payload.endorser?.kid ?? '';
    const voided = e !== null && distrusted(s, e);
    // The admission of a key the walk trusts by another path (its own pin, as
    // when a fresh key was staged with the leaked one as its predecessor after
    // the leak), signed by a distrusted key from its cutoff on: the voided
    // endorsement takes nothing away and grants nothing, so it is no finding.
    // Only the key's first admission: a later one is a second admission,
    // which cuts the key's edge back and redates it, and stays a finding.
    if (voided && voidedByStoredTime(s, e) && s.payload.typ !== 'closure' && trusted.has(s.subject) && admissions.get(s.subject) === s) continue;
    if (voided && !voidedByStoredTime(s, e)) {
      // Voided only because a key document's time is not held against the
      // cutoff: it admits nothing, but a statement the Server would count is
      // no finding. It still dates windows and cuts edges back, so it can
      // only narrow trust. The checks below still apply to it.
      const cutoff = cutoffs.get(e);
      // Unreachable: a signer voided here has a cutoff with an instant (see voidedByStoredTime).
      if (cutoff === null || cutoff === undefined) throw new TypeError(`The distrusted key ${e} has no cutoff instant.`);
      notes.push({
        keyId: s.payload.subject.kid,
        statementId: s.check.id,
        detail: `a ${s.payload.typ} by ${by}, which distrustedKeys distrusts from ${cutoff.instant}; it admits nothing here, because a key document's write time${typeof s.check.input.createdAt === 'string' ? ` (${s.check.input.createdAt})` : ''} is not signed and is not held against the cutoff. A dump taken from the Server holds it to the time it was stored.`,
      });
    } else if (voided) {
      const cutoff = cutoffs.get(e);
      const closed = s.payload.subject.retiredAt;
      const now = byDigest.get(s.subject);
      const ends = now?.distrustCutoff ?? now?.retiredAt ?? null;
      // Dropping a closure the distrusted key signed reopens its subject.
      const reopened = s.payload.typ === 'closure' && closed !== undefined && now?.trusted === true
        && (ends === null || ends > closed)
        ? ` It retired ${s.payload.subject.kid} at ${closed}, and no closure that counts retires it that early now; if ${s.payload.subject.kid} leaked as well, add sha256:${s.subject} to distrustedKeys too.`
        : '';
      const code = s.payload.typ === 'closure' ? 'KEY_CLOSURE_INVALID' : 'KEY_STATEMENT_INVALID';
      const what = `a ${s.payload.typ} by ${by}, which distrustedKeys distrusts ${cutoff ? `from ${cutoff.instant}` : 'entirely'}; it counts for nothing.`;
      if (s.check.input.source !== 'dump' || s.written === null) {
        finding(code, s, `${what}${reopened}`);
      } else {
        // A dump row: held to when the Server stored it.
        const retiredBy = distrustSpans.get(e)?.retiredAt ?? null;
        // A later admission of a trusted key that the key itself signed is
        // the record of its own half leaking, whoever co-signed it: never
        // accounted for, as in the Server.
        const leakedSubject = s.payload.typ !== 'closure' && admissions.get(s.subject) !== s && s.check.subjectSigned && trusted.has(s.subject);
        if (leakedSubject) {
          finding(code, s, `${what} It is also a ${s.payload.typ} ${s.payload.subject.kid} signed after it was already admitted: ${s.payload.subject.kid}'s private half in other hands, which no distrust entry for ${by} accounts for. Move every Server process off ${s.payload.subject.kid}, retire it with force from the key they hold, and give distrustedKeys sha256:${s.subject}@<the instant it leaked> (VAULT_DISTRUSTED_KEYS on every Server process).`);
        } else if (reopened === '' && accountedFor(s, e)) {
          accounted.push({
            keyId: s.payload.subject.kid,
            statementId: s.check.id,
            detail: `${what} Stored before ${retiredBy ?? ''}, when a key the walk trusts retired ${by}, so the distrust entry accounts for it: evidence of what ${by} signed, not a finding.`,
          });
        } else {
          const after = retiredBy === null
            ? ` No closure a key the walk trusts signs retires ${by}, so nothing bounds what the distrust entry accounts for: retire ${by} with force on the Server from a process on a key you hold.`
            : !accountedFor(s, e) ? ` It was stored after ${retiredBy}, when a key the walk trusts retired ${by}: ${by}'s private half is still in use by someone with write access to the Server's database.` : '';
          finding(code, s, `${what}${reopened}${after}`);
        }
      }
      continue;
    }
    if (s.payload.typ === 'closure') {
      const retiredAt = s.payload.subject.retiredAt ?? '';
      const activated = byDigest.get(s.subject)?.trusted === true ? firstActivation.get(s.subject) ?? null : null;
      const signerClosed = e === null ? undefined : closedAt.get(e);
      const before = findings.length;
      // The instant to suggest when nothing earlier is known: the signer's own
      // retirement, each closure's signed instant capped at its write time (a
      // closure dated ahead voids nothing), or else this closure's write time.
      // A pin on the signer stays, since the entry is dated.
      const own = e === null ? [] : closuresOf.get(e) ?? [];
      let until: string | null = s.written === null ? null : instantOfUs(s.written.micro ? s.written.us : s.storedMs * 1000);
      for (const c of own) {
        const capped = notAfterWrite(c.payload.subject.retiredAt ?? '', c);
        if (capped !== '' && (until === null || capped < until)) until = capped;
      }
      const known = until === null ? '' : `; if nothing earlier is known, ${until}, ${own.length > 0 ? 'its retirement' : 'when this closure was stored'}`;
      const distrustHint = `If ${by} leaked, give distrustedKeys sha256:${e ?? ''}@<instant> (VAULT_DISTRUSTED_KEYS on every Server process), the instant being the earliest time ${by} may have leaked${known}. What it signed from that instant on, this closure included, counts for nothing. Keep a trustAnchors pin on ${by} if it has one, and date the entry no later than the leak: beside a pin, everything ${by} stored before the instant still counts.`;
      if (e === null || !pass1.has(e)) finding('KEY_CLOSURE_INVALID', s, 'the closure is signed by a key that is not anchored');
      else if (signerClosed !== undefined && s.at > signerClosed) {
        finding('KEY_CLOSURE_INVALID', s, `the closure is signed by ${by} after its own retirement, and still counts: it ends ${s.payload.subject.kid}'s window at ${retiredAt}. ${distrustHint}`);
      } else if (activated !== null && retiredAt < activated) {
        finding('KEY_CLOSURE_INVALID', s, `the closure retires ${s.payload.subject.kid} at ${retiredAt}, before the ${activated} it was activated, and still counts. ${distrustHint}`);
      } else if (!trusted.has(e) && (trusted.has(s.subject) || vouched.has(s.subject))) {
        // The Server publishes only trusted and vouched keys, and every
        // counting closure of a published key with it, so a walk over the
        // subject's key document cannot verify this one: every document and
        // every audit export carrying it fails offline, whether or not a
        // published closure dates the window as early.
        const published = (closuresOf.get(s.subject) ?? []).filter((c) => trusted.has(c.endorser ?? ''));
        const earlier = published.every((c) => retiredAt < (c.payload.subject.retiredAt ?? ''));
        const forcedAlone = s.payload.forced === true && !published.some((c) => c.payload.forced === true);
        const effect = earlier
          ? `: it ends ${s.payload.subject.kid}'s window at ${retiredAt}, earlier than any closure a published key signs`
          : forcedAlone ? `: it retires ${s.payload.subject.kid} with force, which no closure a published key signs does` : '';
        const at = typeof s.check.input.createdAt === 'string' ? `@${s.check.input.createdAt}` : '';
        // A distrusted signer is never named as a pin. Its closure counts here
        // only where it was stored before the cutoff, or is in a key document,
        // where a closure only narrows trust.
        const remedy = cutoffs.has(e)
          ? ` ${by} is in distrustedKeys, and this closure still counts: ${s.check.input.source === 'dump' && s.written !== null ? `it was stored before the cutoff, so if ${by} leaked earlier, date its entry no later than ${s.check.input.createdAt ?? ''}` : 'a closure it signed in a key document still counts here, since a closure only narrows trust; the Server counts it for nothing only when it was stored at or after the cutoff'}.`
          : `${pinRemedy(e, by)} If it leaked, distrustedKeys sha256:${e}${at} (VAULT_DISTRUSTED_KEYS on the Server) makes this closure, and what ${by} signed after it, count for nothing.`;
        finding('KEY_CLOSURE_INVALID', s, `the closure is signed by ${by}, which is reached but not anchored, and still counts${effect}. No key surface publishes ${by}, so an offline walk over the published statements cannot verify it, and every audit export carrying them fails offline verification.${remedy}`);
      }
      // A retirement dated ahead of when it was stored: the Server never signs
      // one, and it keeps its subject open until then.
      if (e !== null && pass1.has(e) && signedAfterWrite(retiredAt, s) && findings.length === before) {
        finding('KEY_CLOSURE_INVALID', s, `the closure dates ${s.payload.subject.kid}'s retirement at ${retiredAt}, after ${s.check.input.createdAt ?? ''} when it was stored, and still counts: ${s.payload.subject.kid}'s window ends then. The Server never signs a retirement ahead of the call; if ${by} did not sign this, ${distrustHint}`);
      }
      continue;
    }
    if (e !== null && trusted.has(e) && !trusted.has(s.subject) && !carries(e, s.subject)) {
      // Not a finding: the Server wrote an honest succession. The walk was
      // started from the wrong side of it.
      successorPins.add(`sha256:${s.subject}`);
      notes.push({
        keyId: s.payload.subject.kid,
        statementId: s.check.id,
        detail: `${s.payload.subject.kid} is an ${s.payload.subject.alg} key, and its succession from ${by} is signed on ${by}'s side under a classical algorithm, which admits no ML-DSA key. Pin sha256:${s.subject} in trustAnchors: from it the walk reaches ${by} and the keys before it through ${s.payload.subject.kid}'s own signature.`,
      });
    } else if (!trusted.has(s.subject) && (e === null || !trusted.has(e))) {
      finding('KEY_STATEMENT_INVALID', s, `a ${s.payload.typ} that touches no anchored key`);
    } else if (s.at > (closedAt.get(s.subject) ?? Infinity)) {
      finding('KEY_STATEMENT_INVALID', s, `a ${s.payload.typ} of a key stored after its closure; it admits nothing`);
    } else if (admissions.get(s.subject) !== s) {
      // A key is admitted once. What it signs itself in with later is a
      // leaked key naming a predecessor or redating itself.
      finding('KEY_STATEMENT_INVALID', s, `a ${s.payload.typ} its subject signed after it was already admitted: ${s.payload.subject.kid}'s private half in other hands. It is the record of the leak, and no setting clears it: move every Server process off ${s.payload.subject.kid}, retire it with force from the key they hold, and give distrustedKeys sha256:${s.subject}@<the instant it leaked> (VAULT_DISTRUSTED_KEYS on every Server process), which stops what its leaked half signs from then on counting.`);
    } else if (e !== null && trusted.has(s.subject) && !trusted.has(e) && !vouched.has(e)) {
      // The admission of a key trusted by another path (a pin, or the edge
      // back from a key it admitted) whose endorser the walk does not trust:
      // history a forced closure cut off. The Server publishes it with the
      // key and does not publish its endorser, so no offline walk verifies it.
      finding('KEY_STATEMENT_INVALID', s, `${s.payload.subject.kid} is trusted, and its admission is a ${s.payload.typ} signed by ${by}, which the walk does not trust (a forced closure cut it off, or it was never linked). No key surface publishes ${by}, so an offline walk over the published statements cannot verify it, and every audit export carrying them fails offline verification.${pinRemedy(e, by)}`);
    } else if (e !== null && trusted.has(e)) {
      const closed = closedAt.get(e);
      if (closed !== undefined && s.at > closed) finding('KEY_STATEMENT_INVALID', s, `a ${s.payload.typ} by ${by} stored after its closure`);
    }
  }

  // A vouched key is published with its admission, which this host cannot
  // check. Where that admission's endorser is not published either, no
  // verifier off-host can check it from what is published.
  for (const d of vouched) {
    const s = admissions.get(d);
    const e = s?.endorser ?? null;
    if (!s || e === null || trusted.has(e) || vouched.has(e)) continue;
    const by = s.payload.endorser?.kid ?? '';
    finding('KEY_STATEMENT_INVALID', s, `${s.payload.subject.kid} is reached through a trusted key's signature, and its admission is a ${s.payload.typ} signed by ${by}, which no key surface publishes, so an offline walk over the published statements cannot verify it, and every audit export carrying them fails offline verification.${pinRemedy(e, by)}`);
  }

  // Keys an admission names that this walk could not verify. A key document
  // carries a key's admissions but not every endorser, so the walk can date a
  // trusted key's window earlier than the Server did, or not at all.
  const unverifiedAdmission = new Set(checked.flatMap((c) => (
    c.verdict === 'invalid' && c.payload !== null && c.payload.typ !== 'closure' ? [c.payload.subject.spkiSha256] : []
  )));

  // A listed retirement the walk does not sign, read against the Server's own
  // distrust instant (`distrustedFrom`): where the listing was cut at that
  // instant and the walk signs a later retirement or none, the column is the
  // Server's distrust entry, which the caller either was not given or gave
  // another instant. Only the wording of a finding the check below makes
  // anyway, never whether it makes one: `distrustedFrom` is the source's word.
  const givenCutoff = new Map(distrustedKeys.map((d) => [d.spkiSha256, d.cutoff]));
  const sameInstant = (a: string, b: string) => instantUs(a).us === instantUs(b).us;
  const cutByServer = (key: TrustKeyInput, entry: KeyTrustEntry): string | null => {
    const from = key.distrustedFrom;
    if (typeof from !== 'string' || typeof key.retiredAt !== 'string') return null;
    const fromMs = instantMs(from);
    if (Number.isNaN(fromMs) || instantMs(key.retiredAt) !== fromMs) return null;
    if (entry.retiredAt !== null && !(instantMs(entry.retiredAt) > fromMs)) return null;
    const signed = entry.retiredAt === null ? 'no closure this walk could verify retires it' : `the retirement its closures sign is ${entry.retiredAt}`;
    const lead = `retiredAt ${key.retiredAt} is listed as the Server's distrust cutoff for ${key.keyId} (distrustedFrom ${from}), and ${signed}`;
    const caution = `The listing's instant is its unsigned word, so until the Server's operator confirms the entry, read the listed retirement as unexplained. Off a dump the entry also voids every admission ${key.keyId} signed, so a key it admitted that nothing else reaches is no longer trusted and its window no longer graded.`;
    if (!givenCutoff.has(entry.spkiSha256)) {
      return `${lead}: the listing says the Server distrusts the key from that instant (VAULT_DISTRUSTED_KEYS), and this walk was given no distrust entry for it. If the operator confirms it, give distrustedKeys sha256:${entry.spkiSha256}@${from}. ${caution}`;
    }
    const given = givenCutoff.get(entry.spkiSha256) ?? null;
    if (given !== null && sameInstant(given, from)) return null;
    return `${lead}: the distrust entry given for it (${given === null ? 'with no instant' : `from ${given}`}) and the one the listing says the Server applies (VAULT_DISTRUSTED_KEYS, from ${from}) disagree. Confirm the instant with the Server's operator. ${caution}`;
  };

  // Findings on listed keys: their columns against the signed values, compared
  // at millisecond precision, the precision a dump or key document carries.
  for (const key of listedKeys) {
    const entry = entryFor(spkiSha256(key.publicKey));
    const findingsBefore = findings.length;
    if (!entry.trusted || key.keyId !== entry.keyId) continue;
    if (entry.activatedAt !== null && typeof key.activatedAt === 'string' && instantMs(key.activatedAt) !== instantMs(entry.activatedAt)) {
      findings.push({ code: 'CHAIN_KEY_WINDOW_DRIFT', keyId: key.keyId, statementId: null, detail: `activatedAt ${key.activatedAt} differs from the signed ${entry.activatedAt}` });
    } else if (entry.activatedAt === null && typeof key.activatedAt === 'string' && unverifiedAdmission.has(entry.spkiSha256)) {
      // The window then has no lower edge here, which is wider than the
      // listed one: the same drift, read the other way.
      findings.push({ code: 'CHAIN_KEY_WINDOW_DRIFT', keyId: key.keyId, statementId: null, detail: `activatedAt ${key.activatedAt} is signed by no admission this walk could verify` });
    }
    if (entry.distrustCutoff !== null) {
      // The cutoff is no retirement, so a listed key left active is no drift;
      // one listed retired earlier than the cutoff is graded more loosely here
      // than where it was listed (a closure this walk could not verify).
      if (typeof key.retiredAt === 'string' && !(instantMs(key.retiredAt) >= instantMs(entry.distrustCutoff))) {
        findings.push({ code: 'CHAIN_KEY_WINDOW_DRIFT', keyId: key.keyId, statementId: null, detail: cutByServer(key, entry) ?? `retiredAt ${key.retiredAt} is earlier than ${entry.distrustCutoff}, the distrust cutoff this walk ends the key at, and no closure it could verify signs it` });
      }
    } else if (key.status === 'retired') {
      if (entry.retiredAt === null) {
        findings.push({ code: 'KEY_CLOSURE_INVALID', keyId: key.keyId, statementId: null, detail: cutByServer(key, entry) ?? 'the key is listed as retired and no counting closure signs its retirement' });
      } else if (typeof key.retiredAt !== 'string' || instantMs(key.retiredAt) !== instantMs(entry.retiredAt)) {
        findings.push({ code: 'CHAIN_KEY_WINDOW_DRIFT', keyId: key.keyId, statementId: null, detail: cutByServer(key, entry) ?? `retiredAt ${key.retiredAt ?? 'null'} differs from the signed ${entry.retiredAt}` });
      }
    } else if (key.status === 'active' && entry.retiredAt !== null) {
      findings.push({ code: 'CHAIN_KEY_WINDOW_DRIFT', keyId: key.keyId, statementId: null, detail: `the key is listed as active but a counting statement signs its retirement at ${entry.retiredAt}` });
    }
    // An entry given for the key at another instant than the Server's, which
    // no finding above names: the walk ends the key earlier than the Server
    // does (or the listing is cut elsewhere), so it fails what the Server
    // still counts. Said, never graded.
    const from = key.distrustedFrom;
    const given = givenCutoff.get(entry.spkiSha256) ?? null;
    if (findings.length === findingsBefore && typeof from === 'string' && given !== null && !Number.isNaN(instantMs(from)) && !sameInstant(given, from)) {
      notes.push({ keyId: key.keyId, statementId: null, detail: `distrustedKeys gives ${key.keyId} the instant ${given}, and the listing says the Server distrusts it from ${from} (distrustedFrom, VAULT_DISTRUSTED_KEYS): the auditor's entry and the one the listing gives disagree, so what the key signed between the two instants is graded differently here than on the Server. Confirm the instant with the Server's operator.` });
    }
  }

  // A distrusted key the dump's registry lists that no key the walk trusts
  // has retired: nothing bounds what its entry accounts for, so what it
  // signed stays unaccounted until a retirement does. A registry fact, so a
  // key document's listing leaves it out.
  for (const key of listedKeys) {
    const digest = spkiSha256(key.publicKey);
    const span = distrustSpans.get(digest);
    if (key.source !== 'dump' || span === undefined || span.retiredAt !== null || key.keyId !== digest.slice(0, 16)) continue;
    findings.push({
      code: 'KEY_CLOSURE_INVALID',
      keyId: key.keyId,
      statementId: null,
      detail: `distrustedKeys names ${key.keyId} and no closure signed by a key the walk trusts retires it, so nothing bounds what the entry accounts for: chain entries ${key.keyId} signed fail until a retirement does. Retire it with force on the Server (POST /v1/admin/vault/signing-keys/${key.keyId}/retire with {"force": true}) from a process on a key you hold; what it signed before that retirement is then accounted for and listed, and anything it signs after it is reported.`,
    });
  }

  const closures = new Map<string, CountedClosure[]>();
  for (const [subject, list] of closuresOf) {
    const kept = list.flatMap((c): CountedClosure[] => (c.endorser !== null && trusted.has(c.endorser) && c.check.digest !== null
      ? [{ digest: c.check.digest, endorserKeyId: c.endorser.slice(0, 16), retiredAt: c.payload.subject.retiredAt ?? '', history: c.payload.history ?? null }]
      : []));
    if (kept.length > 0) closures.set(subject, kept);
  }

  return {
    order,
    anchors: anchorDigests.map((d) => `sha256:${d}`),
    closures,
    byDigest,
    trusted,
    undecided,
    findings,
    notes,
    successorPins: [...successorPins].sort(),
    accounted,
    distrustSpans,
    source: statementInputs.length > 0 && statementInputs.every((st) => st.source === 'dump') ? 'dump' : 'document',
    statements: {
      total: checked.length,
      valid: checked.filter((c) => c.verdict === 'valid').length,
      invalid: checked.filter((c) => c.verdict === 'invalid').length,
      unverifiable: checked.filter((c) => c.verdict === 'unverifiable').length,
    },
  };
}

// --- Source adapters ---

/** A `vault_key_statements.ndjson` row, as the dump writes it. */
export interface DumpKeyStatementRow {
  id: string;
  kind: string;
  subject_key_id: string;
  endorser_key_id: string | null;
  statement: string[];
  created_at: string;
}

/**
 * Map a dump statement row onto the walk's input, binding every column. The
 * Server writes `subject_key_id` and `created_at` on every row, so one that is
 * missing or not a string maps to `''`, which matches no signed key id and
 * places the statement nowhere: it is KEY_STATEMENT_INVALID.
 */
export function keyStatementFromDumpRow(row: DumpKeyStatementRow): KeyStatementInput {
  return {
    id: row.id,
    kind: row.kind,
    subjectKeyId: typeof row.subject_key_id === 'string' ? row.subject_key_id : '',
    endorserKeyId: row.endorser_key_id,
    cose: Array.isArray(row.statement) ? row.statement : [],
    createdAt: typeof row.created_at === 'string' ? row.created_at : '',
    source: 'dump',
  };
}

/** A `vault_signing_keys.ndjson` row, as the dump writes it. */
export interface DumpSigningKeyRow {
  key_id: string;
  public_key: string;
  algorithm?: string | null;
  status?: string | null;
  activated_at?: string | null;
  retired_at?: string | null;
}

/** Map a dump key row onto the walk's input. */
export function trustKeyFromDumpRow(row: DumpSigningKeyRow): TrustKeyInput {
  return {
    keyId: row.key_id,
    publicKey: row.public_key,
    algorithm: typeof row.algorithm === 'string' ? row.algorithm : null,
    status: row.status === 'active' || row.status === 'retired' ? row.status : null,
    activatedAt: row.activated_at ?? null,
    retiredAt: row.retired_at ?? null,
    source: 'dump',
  };
}

/**
 * A key's statement as the key documents list it. A Server that publishes
 * write order gives each its row `id` and `createdAt` (RFC 3339 UTC at
 * microsecond precision); an older one gives neither.
 */
export interface PublishedKeyStatement {
  /** The statement row's id (a uuid): the write order's tie-break. */
  id?: string;
  kind: string;
  /** When the database stored the statement: the write order. */
  createdAt?: string;
  cose: string[];
}

/**
 * The statements of a document keyed by key id. When any statement of the
 * document carries `createdAt`, the document publishes write order, so one
 * without it (or with another type) maps to `''` and is KEY_STATEMENT_INVALID
 * rather than turning the whole document back to the signed order. A
 * statement with no `id` is named `<prefix><keyId>#<index>`. Internal: the
 * export path reads supplied keys' statements with it; not re-exported.
 */
export function statementsFromMap(byKey: Iterable<[string, unknown]>, source: string, prefix = ''): KeyStatementInput[] {
  const entries = [...byKey];
  for (const [keyId, list] of entries) {
    if (list !== undefined && list !== null && !Array.isArray(list)) throw new TypeError(`${source}: the statements for key ${keyId} are not an array.`);
  }
  const timed = entries.some(([, list]) => Array.isArray(list) && list.some((st: unknown) => asRecord(st)?.['createdAt'] !== undefined));
  const out: KeyStatementInput[] = [];
  for (const [keyId, list] of entries) {
    if (!Array.isArray(list)) continue;
    list.forEach((st: unknown, i) => {
      const r = asRecord(st);
      if (!r || typeof r['kind'] !== 'string' || !Array.isArray(r['cose'])) {
        throw new TypeError(`${source}: statement ${i} for key ${keyId} is not { kind, cose: [base64...] }.`);
      }
      const id = typeof r['id'] === 'string' ? r['id'] : `${prefix}${keyId}#${i}`;
      const createdAt = r['createdAt'];
      out.push({
        id,
        kind: r['kind'],
        subjectKeyId: keyId,
        source: 'document',
        cose: r['cose'] as string[],
        ...(timed ? { createdAt: typeof createdAt === 'string' ? createdAt : '' } : {}),
      });
    });
  }
  return out;
}

/** The key statements of an audit export's `exportMetadata.signingKeyStatements`. */
export function keyStatementsFromExport(
  signingKeyStatements: Readonly<Record<string, readonly PublishedKeyStatement[]>> | undefined | null,
): KeyStatementInput[] {
  if (signingKeyStatements === undefined || signingKeyStatements === null) return [];
  if (typeof signingKeyStatements !== 'object' || Array.isArray(signingKeyStatements)) {
    throw new TypeError('signingKeyStatements must be an object keyed by key id.');
  }
  return statementsFromMap(Object.entries(signingKeyStatements), 'signingKeyStatements');
}

/** The `/v1/verification-keys` document, as far as the walk reads it. */
export interface VerificationKeysDocument {
  data: ReadonlyArray<{
    keyId: string;
    publicKey: string;
    algorithm?: string | null;
    status?: string | null;
    activatedAt?: string | null;
    retiredAt?: string | null;
    /** The Server's `VAULT_DISTRUSTED_KEYS` instant for the key: see {@link TrustKeyInput.distrustedFrom}. */
    distrustedFrom?: string | null;
    statements?: readonly PublishedKeyStatement[];
  }>;
  anchoredFrom?: string | null;
  keyStatementFormat?: string;
}

/**
 * The walk's inputs from a `/v1/verification-keys` document: its keys and
 * the statements each carries. Throws `TypeError` when the document names a
 * statement format this verifier does not read.
 */
export function keyStatementsFromVerificationKeys(doc: VerificationKeysDocument): { keys: TrustKeyInput[]; statements: KeyStatementInput[] } {
  // Checked through an `unknown` copy so the guard does not retype `doc.data` as `any[]`.
  const rawData: unknown = doc?.data;
  if (doc === null || typeof doc !== 'object' || !Array.isArray(rawData)) {
    throw new TypeError('Expected the /v1/verification-keys document: { data: [...], keyStatementFormat, anchoredFrom }.');
  }
  if (doc.keyStatementFormat !== undefined && doc.keyStatementFormat !== KEY_STATEMENT_CTY) {
    throw new TypeError(`keyStatementFormat ${JSON.stringify(doc.keyStatementFormat)} is not ${KEY_STATEMENT_CTY}; upgrade the verifier.`);
  }
  const keys: TrustKeyInput[] = doc.data.map((k) => ({
    keyId: k.keyId,
    publicKey: k.publicKey,
    algorithm: k.algorithm ?? null,
    status: k.status === 'active' || k.status === 'retired' ? k.status : null,
    activatedAt: k.activatedAt ?? null,
    retiredAt: k.retiredAt ?? null,
    ...(typeof k.distrustedFrom === 'string' ? { distrustedFrom: k.distrustedFrom } : {}),
  }));
  const statements = statementsFromMap(doc.data.map((k) => [k.keyId, k.statements] as [string, unknown]), 'verification-keys');
  return { keys, statements };
}

/**
 * Mark every key of a registry with the walk's verdict, and give each anchored
 * key the window its statements sign in place of whatever window it carried,
 * as the Server grades entries. An anchored key no statement dates carries no
 * edge on that side. A key is anchored only when its key id is the
 * fingerprint of its own SPKI: a row filed under another key's id names that
 * key's entries, and is anchored to nothing. On a walk over a dump, a key a
 * `distrustedKeys` entry names also carries its {@link DistrustSpan}
 * (`distrustSpan`), which lets `verifyChain` account for what it signed.
 */
export function applyKeyTrust(registry: KeyRegistry, trust: KeyTrust): KeyRegistry {
  const out = new Map<string, VerificationKey>();
  for (const [keyId, key] of registry) {
    const digest = typeof key.spkiBase64 === 'string' ? spkiSha256(key.spkiBase64) : '';
    const bound = keyId === digest.slice(0, 16) && key.keyId === keyId;
    const anchored = bound && trust.trusted.has(digest);
    const state: KeyTrustState = anchored ? 'anchored' : bound && trust.undecided.has(digest) ? 'undecided' : 'unanchored';
    const { activatedAt: _a, retiredAt: _r, ...rest } = key;
    const next: VerificationKey = { ...rest, trust: state };
    const signed = trust.byDigest.get(digest);
    const span = bound && trust.source === 'dump' ? trust.distrustSpans.get(digest) : undefined;
    if (span !== undefined) next.distrustSpan = { cutoff: span.cutoff, retiredAt: span.retiredAt };
    if (anchored && signed) {
      if (signed.activatedAt !== null) next.activatedAt = signed.activatedAt;
      if (signed.retiredAt !== null) next.retiredAt = signed.retiredAt;
      if (signed.distrustCutoff !== null) next.distrustCutoff = signed.distrustCutoff;
    } else {
      if (_a !== undefined) next.activatedAt = _a;
      if (_r !== undefined) next.retiredAt = _r;
    }
    out.set(keyId, next);
  }
  return out;
}

/**
 * Whether a verification can be read as trusted.
 *
 * - `walked`: the key statements were walked from the caller's anchors and at
 *   least one signature verified under a key they anchor. The one status a
 *   passing result is trusted on.
 * - `no_anchor`: no `trustAnchors` were given, so no key was anchored and
 *   every key was taken on the word of whoever embedded or supplied it. A
 *   pass is not a trusted verdict.
 * - `no_anchored_signature`: the walk ran, but no signature in the artifact
 *   verified under a key it anchors (every entry is unsigned history, or the
 *   chain broke first). An unsigned entry proves nothing about who wrote it,
 *   so a pass is not a trusted verdict either.
 *
 * Every surface reads `no_anchor` and `no_anchored_signature` alike: a pass
 * on either is `unanchored`, never `trusted`.
 */
export type KeyTrustStatus = 'walked' | 'no_anchor' | 'no_anchored_signature';

/**
 * The one-word reading of a verification result, as every surface prints it:
 * `failed` when it is not valid, `trusted` when it is valid and the walk
 * anchored a signature (`keyTrust.status: 'walked'`), and `unanchored` when it
 * is valid but rests on nothing pinned, or when the only thing that failed is
 * that nothing is signed by a key the pinned trustAnchors anchor (see
 * {@link verdictOf}). `unverifiable` when it is not valid and would be valid
 * if the signature checks this host refused, under algorithms this build
 * supports, had verified: nothing was found wrong, and the signatures this
 * host refused were not verified
 * (see {@link isUnverifiable}). Read this rather than `valid`
 * alone: a valid result with no `trustAnchors` is `unanchored`.
 */
export type Verdict = 'trusted' | 'unanchored' | 'unverifiable' | 'failed';

/**
 * Whether a result is `unverifiable`: it is not valid, at least one signature
 * check could not be computed (`uncomputable.count`), this host refused an
 * algorithm this build supports (an `uncomputable.algorithms` entry with cause
 * `host`), and the same input with the same options would be valid if the
 * checks this host refused had verified (`passesIfComputed`, a rerun inside
 * `verifyAsIfHostComputed`, called only when the rest holds).
 *
 * Nothing else is assumed in that rerun: a check under a key of a type this
 * build cannot compute still fails, a signature that was checked and did not
 * verify still fails, and hash, link and count checks run as they are. So a
 * finding that follows only from a refused check (a key closure the refused
 * key signed, an entry under a key the walk could not reach past it) leaves
 * the result `unverifiable`, and any other failure makes it `failed`.
 *
 * The verdict is reserved for a refusal the verifier establishes on this host
 * itself: cause `host` rests on this build's own known-answer test of the
 * algorithm (`runtimeCanCompute`), which nothing in an artifact can change.
 * On a host that computes every algorithm this build supports there is no such
 * cause, the rerun never runs, and no artifact reads `unverifiable`.
 */
export function isUnverifiable(result: {
  valid: boolean;
  uncomputable: Pick<Uncomputable, 'count' | 'algorithms'>;
  passesIfComputed: () => boolean;
}): boolean {
  if (result.valid || result.uncomputable.count === 0) return false;
  if (!result.uncomputable.algorithms.some((a) => a.cause === 'host')) return false;
  return result.passesIfComputed();
}

/**
 * The {@link Verdict} of a result, with the could-not-compute rule first:
 * `unverifiable` when {@link isUnverifiable} holds, and otherwise whatever
 * `otherwise` gives (`sealedVerdict(verdictOf(...))`, which is called only
 * then, so its reruns cost nothing on an unverifiable result). So a real
 * failure anywhere is `failed`, a result that would be valid had this host
 * computed the algorithms it refused is `unverifiable`, and the `unanchored`
 * readings of a pin that was not met or that predates the move to ML-DSA
 * apply only to a result that is not. `valid` is unchanged: an unverifiable
 * result is not valid.
 */
export function unverifiableVerdict(
  result: { valid: boolean; uncomputable: Pick<Uncomputable, 'count' | 'algorithms'>; passesIfComputed: () => boolean },
  otherwise: () => Verdict,
): Verdict {
  return isUnverifiable(result) ? 'unverifiable' : otherwise();
}

/**
 * The {@link Verdict} of a result that carries `valid` and a `keyTrust` report.
 *
 * Pass `passesUnpinned` on a run that supplied trustAnchors: it reruns the
 * same input with the same options minus `trustAnchors` and `distrustedKeys`
 * and says whether that run is valid. A pinned run that failed, whose walk
 * anchored no key at all, and whose unpinned rerun passes, is `unanchored`
 * rather than `failed`: the only thing wrong is that the pin reaches nothing
 * in the artifact (the key-statement findings and CHAIN_SIGNING_KEY_UNANCHORED
 * entries such a walk reports all follow from that). That is an export checked
 * against another Server's pin, and equally one re-signed wholesale under keys
 * of its own; neither is trusted, and the result keeps `valid: false`. An
 * artifact in which the pin anchors even one key stays `failed`, since an
 * entry beside it under an unanchored key is a substitution.
 *
 * Pass `passesPinnedOn` as well: it reruns the same input with `trustAnchors`
 * replaced by the list it is given and says whether that run is valid. A
 * pinned run that failed, whose pin is a classical key that handed over to an
 * ML-DSA key (`keyTrust.successorPins`), and whose rerun with those keys
 * pinned beside it passes, is `unanchored` too: the pin predates the move to
 * ML-DSA, and the only thing wrong is that a classical pin does not reach the
 * keys after it. The pinned key itself signed the handover, so this is not a
 * key from elsewhere; it is still not a trusted verdict, since nothing
 * post-quantum links the pin to them. The result keeps `valid: false`.
 *
 * This never returns `unverifiable`: wrap it in {@link unverifiableVerdict},
 * which takes precedence over both `unanchored` readings of a failed run.
 */
export function verdictOf(
  result: { valid: boolean; keyTrust: Pick<KeyTrustReport, 'status' | 'anchoredKeyIds'> & Partial<Pick<KeyTrustReport, 'anchors' | 'successorPins'>> },
  passesUnpinned?: () => boolean,
  passesPinnedOn?: (trustAnchors: string[]) => boolean,
): Verdict {
  if (!result.valid) {
    const pinNotMet = pinReachesNoKey(result.keyTrust) && passesUnpinned !== undefined && passesUnpinned();
    if (pinNotMet) return 'unanchored';
    return pinPredatesSuccessors(result.keyTrust, passesPinnedOn) ? 'unanchored' : 'failed';
  }
  return result.keyTrust.status === 'walked' ? 'trusted' : 'unanchored';
}

/** Whether a pinned walk anchored no key at all: the pin names nothing this input holds or links to. */
export function pinReachesNoKey(keyTrust: Pick<KeyTrustReport, 'status' | 'anchoredKeyIds'>): boolean {
  return keyTrust.status === 'no_anchored_signature' && keyTrust.anchoredKeyIds.length === 0;
}

/**
 * Whether a failed pinned run failed only because its pin predates the move to
 * ML-DSA: the walk names successor keys, and the same input passes with them
 * pinned beside the anchors given.
 */
export function pinPredatesSuccessors(
  keyTrust: Partial<Pick<KeyTrustReport, 'anchors' | 'successorPins'>>,
  passesPinnedOn?: (trustAnchors: string[]) => boolean,
): boolean {
  const successors = keyTrust.successorPins ?? [];
  return successors.length > 0 && passesPinnedOn !== undefined
    && passesPinnedOn([...new Set([...(keyTrust.anchors ?? []), ...successors])]);
}

/**
 * What to tell the holder of a pin that predates the move to ML-DSA (a result
 * whose verdict is `unanchored`, `valid` false and `keyTrust.successorPins`
 * not empty): what happened, that it is not evidence of tampering, and which
 * key to confirm and pin.
 */
export function pinPredatesDetail(successorPins: readonly string[]): string {
  const keys = successorPins.join(', ');
  return `The trust anchor given is a key from before this Server moved to ML-DSA. It signed the handover to ${keys}, and a classical signature does not anchor an ML-DSA key, so the keys after it, and what they signed or retired, are not anchored from this pin. Nothing else failed: with ${successorPins.length === 1 ? 'that key' : 'those keys'} pinned as well, everything here verifies. This is not a trusted verdict and not evidence of tampering. Confirm the Server's current pin with its operator (the installer prints it) and verify again with it.`;
}

/**
 * A verdict, given how the entries classical keys signed stand against the
 * history seals: `trusted` becomes `unanchored` when any such entry is
 * unsealed, since it then rests on a classical signature no ML-DSA key vouches
 * for. Every other verdict is unchanged.
 */
export function sealedVerdict(verdict: Verdict, historySeal: { unsealed: number }): Verdict {
  return verdict === 'trusted' && historySeal.unsealed > 0 ? 'unanchored' : verdict;
}

/** What a verification result says about key anchoring. */
export interface KeyTrustReport {
  /** See {@link KeyTrustStatus}. */
  status: KeyTrustStatus;
  detail: string;
  /** The anchors walked from, as `sha256:<hex>`. */
  anchors: string[];
  /** The artifact's own claim of the key it was anchored from (`sha256:<hex>`), when it carries one. */
  anchoredFrom: string | null;
  /** Whether `anchoredFrom` is one of `anchors`; null when either is absent. */
  anchoredFromPinned: boolean | null;
  /** How the statements were ordered (see `computeKeyTrust`); null when no walk ran. */
  order: 'written' | 'signed' | null;
  anchoredKeyIds: string[];
  unanchoredKeyIds: string[];
  undecidedKeyIds: string[];
  findings: KeyRegistryFinding[];
  /** Non-fatal notes from the walk (see {@link KeyTrustNote}); they never fail a verdict. */
  notes: KeyTrustNote[];
  /**
   * The ML-DSA keys (`sha256:<hex>`) an anchored classical key handed over to
   * in a succession the walk verified on the classical side and did not
   * follow, since a classical signature admits no ML-DSA key. Not empty means
   * the pin predates the move to ML-DSA: the keys after it, and what they
   * signed, are unanchored from that pin alone (see {@link verdictOf}).
   */
  successorPins: string[];
  /**
   * Non-fatal: the statements of a dump a `distrustedKeys` key signed that its
   * entry and a trusted key's retirement of it account for (see
   * {@link KeyTrust.accounted}). Listed, never a finding.
   */
  accounted: KeyTrustNote[];
}

/**
 * Summarize a registry after `applyKeyTrust` (or with `trust` null when no
 * walk ran). A walked report says `walked` until the caller settles it with
 * {@link settleKeyTrust}, once it knows whether any signature verified under
 * an anchored key. `anchoredFrom` that is not a string is read as absent.
 */
export function reportKeyTrust(registry: KeyRegistry, trust: KeyTrust | null, anchoredFrom: string | null): KeyTrustReport {
  const ids = (state: KeyTrustState) => [...registry.values()].filter((k) => k.trust === state).map((k) => k.keyId).sort();
  if (typeof anchoredFrom !== 'string') anchoredFrom = null;
  if (trust === null) {
    return {
      status: 'no_anchor',
      detail: 'No trustAnchors were given, so no key was anchored and this is not a trusted verdict: every key was taken on the word of whoever embedded or supplied it, and a key written into the Server\'s database alone would verify. Pin the SPKI digest of a vault key you hold or took out of band (sha256:<hex>) as trustAnchors.',
      anchors: [],
      anchoredFrom,
      anchoredFromPinned: null,
      order: null,
      anchoredKeyIds: [],
      unanchoredKeyIds: [],
      undecidedKeyIds: [],
      findings: [],
      notes: [],
      successorPins: [],
      accounted: [],
    };
  }
  const unanchored = ids('unanchored');
  return {
    status: 'walked',
    detail: unanchored.length === 0
      ? `Every key is linked by signed key statements to ${trust.anchors.join(', ')}.`
      : `Keys ${unanchored.join(', ')} are not linked by any signed key statement to ${trust.anchors.join(', ')}; entries they signed fail CHAIN_SIGNING_KEY_UNANCHORED.`,
    anchors: trust.anchors,
    anchoredFrom,
    anchoredFromPinned: anchoredFrom === null ? null : trust.anchors.includes(anchoredFrom.toLowerCase()),
    order: trust.order,
    anchoredKeyIds: ids('anchored'),
    unanchoredKeyIds: unanchored,
    undecidedKeyIds: ids('undecided'),
    findings: trust.findings,
    notes: trust.notes,
    successorPins: trust.successorPins,
    accounted: trust.accounted,
  };
}

/**
 * Settle a walked report once the caller has counted the signatures that
 * verified under an anchored key (an export's or a dump's entries whose
 * signature checked out, since under a walk every such key is anchored).
 * With none, the report becomes `no_anchored_signature`: the pin was walked,
 * but nothing in the artifact is signed by a key it anchors, so a pass is not
 * a trusted verdict. Any other report is returned as it is.
 */
export function settleKeyTrust(report: KeyTrustReport, anchoredSignatures: number): KeyTrustReport {
  if (report.status !== 'walked' || anchoredSignatures > 0) return report;
  return {
    ...report,
    status: 'no_anchored_signature',
    detail: `The key statements were walked from ${report.anchors.join(', ')}, but no signature here verified under a key they anchor, so this is not a trusted verdict: an entry written before the install began signing carries no signature, and proves nothing about who wrote it.`,
  };
}
