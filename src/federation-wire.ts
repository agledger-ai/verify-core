/**
 * The sealed federation message on a receiving Server's chain entry.
 *
 * When a peer's signed message (a state transition, a settlement signal, a
 * dispute leg, a co-sign request) is accepted, the receiver's chain entry for
 * it carries `payload.wire`: the message as the sender signed it, with the
 * sender's registered key, the recipient hub id, the method, path, body hash,
 * timestamp, nonce, signature, and a copy of the body the hash covers. The
 * receiver's own vault signature covers all of that, so the entry proves what
 * the receiver accepted; verifying the sealed signature under the sender's
 * federation key proves what the sender asserted, from the receiver's export
 * alone.
 *
 * The recipe is the Server's `federationPeerAuth` check, re-run offline:
 *
 *   bodyHash  = sha256 hex over the RFC 8785 (JCS) canonical JSON of `body`
 *   signInput = `<scheme>:<recipientHubId>:<method>:<path>:<bodyHash>:<timestamp>:<nonce>`
 *   verify `signature` over the UTF-8 sign-input under `senderPublicKey`
 *
 * The algorithm is the key's own: ML-DSA-87 or ES384, the signature base64url
 * without padding, or Ed25519 with a hex signature on a message a Server
 * before 4.0.0 sealed.
 *
 * then the entry's own fields against the body it sealed (the state the entry
 * projects is the state the body carried, and so on). Entries from before the
 * Server sealed messages, and entries a direct projection wrote, carry no
 * `wire`; absent is not a failure.
 */
import { createHash } from 'node:crypto';
import { rfc3339Ms } from './instant.js';
import { declaredKeyAlgorithm, isFipsActive, judgingKeyStatements, resolveKeyAlgorithm, runtimeCanCompute, signatureShape, verifySignatureBytes, type KeyAlgorithm } from './primitives.js';

export const FEDERATION_WIRE_SCHEME = 'agledger.federation.v2';

/** The sealed message as the receiver stores it under `payload.wire`. */
export interface FederationWire {
  scheme: string;
  senderHubId: string;
  /** The sender's federation key as registered at handshake: base64 SPKI DER (ML-DSA-87, ES384, or Ed25519 before Server 4.0.0, which also stored the raw 32 bytes). */
  senderPublicKey: string;
  recipientHubId: string;
  method: string;
  path: string;
  /** SHA-256 hex over the RFC 8785 canonical JSON of `body`. */
  bodyHash: string;
  timestamp: string;
  nonce: string;
  /** The signature over the sign-input: base64url without padding (ML-DSA-87, ES384 as low-S r||s), or 128 hex characters under an Ed25519 key. */
  signature: string;
  /** The request body as received, the bytes `bodyHash` covers. */
  body: Record<string, unknown>;
}

/** The domain a federation key statement's signatures sign under. */
export const FEDERATION_KEY_STATEMENT_DOMAIN = 'agledger.federation.key-statement.v1';

/** One statement of a {@link FederationKeyHistoryDocument}, as served. */
export interface FederationKeyHistoryStatement {
  id: string;
  kind: string;
  /** The RFC 8785 (JCS) bytes both signatures cover, after the domain and a colon. */
  payload: string;
  subjectSignature: string;
  predecessorSignature: string | null;
  createdAt?: string;
}

/**
 * A publisher's `GET /.well-known/agledger-federation-keys.json`, as served.
 * Only `hubId`, `statementDomain` and the signed `statements` are read: the
 * `keys` summary is the publisher's own unsigned reading of them, so the
 * windows are taken from the statements instead.
 */
export interface FederationKeyHistoryDocument {
  hubId: string | null;
  statementDomain: string;
  statements: ReadonlyArray<FederationKeyHistoryStatement>;
  anchoredFrom?: string | null;
  keys?: unknown;
}

/**
 * One federation key a sender hub is trusted under, base64 SPKI DER, with the
 * window its signed statements give it. Both bounds are null for a key given
 * without a history: it is trusted at any time, as before histories existed.
 */
export interface FederationTrustedKey {
  publicKey: string;
  /** When the key took over; null when no signed statement bounds it from below. */
  activatedAt: string | null;
  /** When the next key took over; null while no succession signed by this key and its successor ends it. */
  retiredAt: string | null;
}

/**
 * Sender hub id to the federation keys its messages are trusted under, as
 * `buildFederationKeyRegistry` builds it: each pinned key, and with a history
 * every key linked to a pin by successions both keys signed.
 */
export type FederationKeyRegistry = ReadonlyMap<string, ReadonlyArray<FederationTrustedKey>>;

/**
 * One sender's federation key, the list shape `buildFederationKeyRegistry`
 * takes. `publicKey` is a key you hold for the hub by other means (the
 * `signingPublicKey` your peer row holds, or one its operator confirmed);
 * with `history`, the publisher's key-history document, every earlier or later
 * key a chain of successions links to it is trusted too, inside its window. A
 * hub may be named more than once, to pin keys no succession links: a key
 * listed `linked: false`, or a key the history does not list at all (one in
 * use before a change made with neither predecessor setting), which is then
 * trusted on its own at any time. At least one pin for a hub with a history
 * must be a key that history lists.
 */
export interface FederationKeyEntry {
  hubId: string;
  publicKey: string;
  history?: FederationKeyHistoryDocument;
}

/** The 12-byte SPKI prefix of an Ed25519 key: SEQUENCE { AlgorithmIdentifier(id-Ed25519), BIT STRING }. */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** The algorithms a federation key signs messages with. Ed25519 signed them before Server 4.0.0. */
const FEDERATION_ALGORITHMS: ReadonlySet<string> = new Set(['ML-DSA-87', 'ES384', 'Ed25519']);

/** The order of P-384, for the low-S form an ES384 federation signature takes. */
const P384_ORDER = BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');

/**
 * The federation algorithm a base64 SPKI DER key is for, or null. Read from
 * the key's structure first, so an ML-DSA or Ed25519 key reads as itself on a
 * host that cannot load it.
 */
function federationKeyAlgorithm(spkiBase64: string): KeyAlgorithm | null {
  const declared = declaredKeyAlgorithm(Buffer.from(spkiBase64, 'base64'));
  const alg = declared ?? resolveKeyAlgorithm(spkiBase64);
  return typeof alg === 'object' && FEDERATION_ALGORITHMS.has(alg.name) ? alg : null;
}

/**
 * A federation key as base64 SPKI DER: an ML-DSA-87 or ES384 key as it is,
 * and an Ed25519 key (a Server before 4.0.0) from either form that Server's
 * peer table held, SPKI DER or the raw 32-byte key. Returns null for anything
 * else (so a caller refuses it by name rather than verifying nothing under
 * it).
 */
export function normalizeFederationKey(publicKeyBase64: string): string | null {
  if (typeof publicKeyBase64 !== 'string' || publicKeyBase64.length === 0) return null;
  let bytes: Buffer;
  try {
    bytes = Buffer.from(publicKeyBase64, 'base64');
  } catch {
    return null;
  }
  if (bytes.length === 32) return Buffer.concat([ED25519_SPKI_PREFIX, bytes]).toString('base64');
  const spki = bytes.toString('base64');
  return federationKeyAlgorithm(spki) === null ? null : spki;
}

/**
 * The bytes of a federation signature in the one spelling its key's algorithm
 * takes, else null: 128 hex characters under an Ed25519 key; under ML-DSA-87
 * or ES384, base64url without padding that decodes to exactly the algorithm's
 * length and encodes back to the same characters, and for ES384 the low-S
 * form of r||s.
 */
function federationSignatureBytes(alg: KeyAlgorithm, signature: string): Uint8Array | null {
  if (typeof signature !== 'string') return null;
  if (alg.name === 'Ed25519') return HEX_SIG.test(signature) ? Buffer.from(signature, 'hex') : null;
  if (signature.length !== Math.ceil((alg.signatureLength * 4) / 3)) return null;
  const bytes = Buffer.from(signature, 'base64url');
  if (bytes.length !== alg.signatureLength || bytes.toString('base64url') !== signature) return null;
  if (alg.name === 'ES384' && BigInt(`0x${bytes.subarray(bytes.length / 2).toString('hex')}`) > P384_ORDER / 2n) return null;
  return bytes;
}

/** How a signature under `alg` is spelled, for a failure line. */
function signatureSpelling(alg: KeyAlgorithm): string {
  return alg.name === 'Ed25519'
    ? '64 bytes of hex'
    : `${alg.signatureLength} bytes of base64url without padding${alg.name === 'ES384' ? ', r||s with low S' : ''}`;
}

/** Why this host cannot compute `alg`, for a line that says nothing was verified. */
function cannotCompute(alg: KeyAlgorithm): string {
  return alg.name === 'Ed25519'
    ? 'this host cannot compute Ed25519 (an active OpenSSL FIPS provider carries no EdDSA)'
    : `this host cannot compute ${alg.name}${alg.name.startsWith('ML-DSA') && isFipsActive() ? ' (the OpenSSL FIPS provider active on this host did not compute it)' : ''}`;
}

const INSTANT_US = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX_SIG = /^[0-9a-f]{128}$/i;

function spkiSha256(spkiBase64: string): string {
  return createHash('sha256').update(Buffer.from(spkiBase64, 'base64')).digest('hex');
}

interface KeyRef {
  publicKey: string;
  spkiSha256: string;
}

interface StatementPayload {
  typ: 'genesis' | 'succession';
  subject: KeyRef & { activatedAt: string | null };
  predecessor?: KeyRef & { retiredAt: string };
}

function keyRef(value: unknown, extra: string): (KeyRef & Record<string, unknown>) | null {
  if (!isRecord(value)) return null;
  if (Object.keys(value).some((k) => k !== 'publicKey' && k !== 'spkiSha256' && k !== extra)) return null;
  const { publicKey, spkiSha256: digest } = value;
  if (typeof publicKey !== 'string' || typeof digest !== 'string' || !HEX64.test(digest)) return null;
  if (normalizeFederationKey(publicKey) !== publicKey || spkiSha256(publicKey) !== digest) return null;
  return value as KeyRef & Record<string, unknown>;
}

function verifyStatementSignature(publicKey: string, signature: string, payload: string, hubId: string): boolean {
  // A federation key's history decides which keys a peer hub signs with: a
  // key statement, read as this host reads it in a rerun that assumes none.
  return judgingKeyStatements(() => verifyStatementSignatureOnHost(publicKey, signature, payload, hubId));
}

function verifyStatementSignatureOnHost(publicKey: string, signature: string, payload: string, hubId: string): boolean {
  const alg = federationKeyAlgorithm(publicKey);
  if (alg === null) return false;
  // Checks that need no computation run before this host's capability is asked.
  const bytes = federationSignatureBytes(alg, signature);
  if (bytes === null || signatureShape(alg, bytes) !== 'signature') return false;
  if (!runtimeCanCompute(alg)) {
    throw new TypeError(`The federation key history for hub ${hubId} cannot be checked: ${cannotCompute(alg)}.`);
  }
  return verifySignatureBytes(publicKey, Buffer.from(`${FEDERATION_KEY_STATEMENT_DOMAIN}:${payload}`, 'utf8'), bytes);
}

/**
 * The payload of one served key statement when it holds as the Server holds
 * it, else why not. Holds: the payload is its own JCS form with only the
 * statement fields, names `hubId`, its `typ` is the statement's `kind`, the
 * keys are federation keys as SPKI DER matching their digests, the instants are
 * microsecond RFC 3339, a succession hands over at the instant its subject
 * takes over and carries the predecessor's signature, a genesis carries none,
 * and every signature verifies.
 */
function verifyKeyStatement(stmt: FederationKeyHistoryStatement, hubId: string): StatementPayload | string {
  if (!isRecord(stmt) || typeof stmt.payload !== 'string') return 'it carries no payload string';
  let parsed: unknown;
  try {
    parsed = JSON.parse(stmt.payload);
  } catch {
    return 'its payload is not JSON';
  }
  if (!isRecord(parsed) || canonicalizeJson(parsed) !== stmt.payload) return 'its payload is not in its RFC 8785 canonical form';
  if (Object.keys(parsed).some((k) => !['typ', 'hubId', 'subject', 'predecessor'].includes(k))) return 'its payload carries a field a statement does not';
  const typ = parsed.typ;
  if (typ !== 'genesis' && typ !== 'succession') return `its typ is ${JSON.stringify(typ)}`;
  if (stmt.kind !== typ) return `its kind ${JSON.stringify(stmt.kind)} is not its payload's typ ${typ}`;
  if (parsed.hubId !== hubId) return `it names hub ${JSON.stringify(parsed.hubId)}`;
  const subject = keyRef(parsed.subject, 'activatedAt');
  if (subject === null) return 'its subject is not a federation key with its digest';
  const activatedAt = subject.activatedAt;
  if (!(activatedAt === null || (typeof activatedAt === 'string' && INSTANT_US.test(activatedAt)))) return 'its subject.activatedAt is not a microsecond RFC 3339 instant or null';
  let predecessor: StatementPayload['predecessor'];
  if (parsed.predecessor !== undefined) {
    const pred = keyRef(parsed.predecessor, 'retiredAt');
    if (pred === null) return 'its predecessor is not a federation key with its digest';
    if (typeof pred.retiredAt !== 'string' || pred.retiredAt !== activatedAt) return 'its predecessor.retiredAt is not its subject.activatedAt';
    if (pred.spkiSha256 === subject.spkiSha256) return 'it names one key as its own predecessor';
    predecessor = { publicKey: pred.publicKey, spkiSha256: pred.spkiSha256, retiredAt: pred.retiredAt };
  } else if (activatedAt !== null) {
    return 'it activates a key at a signed instant without naming a predecessor';
  }
  if (typ === 'succession' && predecessor === undefined) return 'it is a succession with no predecessor';
  if (!verifyStatementSignature(subject.publicKey, stmt.subjectSignature, stmt.payload, hubId)) return 'its subjectSignature does not verify under its subject key';
  if (typ === 'succession') {
    if (typeof stmt.predecessorSignature !== 'string' || predecessor === undefined || !verifyStatementSignature(predecessor.publicKey, stmt.predecessorSignature, stmt.payload, hubId)) {
      return 'its predecessorSignature does not verify under its predecessor key';
    }
  } else if (stmt.predecessorSignature !== null && stmt.predecessorSignature !== undefined) {
    return 'it is a genesis carrying a predecessorSignature';
  }
  return {
    typ,
    subject: { publicKey: subject.publicKey, spkiSha256: subject.spkiSha256, activatedAt },
    ...(predecessor ? { predecessor } : {}),
  };
}

/**
 * A federation key history that does not hold for the keys pinned beside it:
 * the pin is not a key the history admits, the statement that admits it does
 * not verify, or the document is another hub's or another domain's. A
 * `TypeError`, as every refused `federationKeys` input is, carrying the
 * canonical `code`.
 */
export class FederationKeyHistoryError extends TypeError {
  readonly code = 'FEDERATION_KEY_HISTORY_INVALID' as const;
  constructor(message: string) {
    super(message);
    this.name = 'FederationKeyHistoryError';
  }
}

/**
 * The keys a pin and the histories given for its hub trust: the pin, and
 * every key a chain of successions links to it, each succession counted only
 * when it is the statement admitting its subject (the first in write order),
 * as the Server walks it. A genesis names its predecessor without that key's
 * signature, so it links nothing.
 */
function trustedKeysFromHistory(
  hubId: string,
  pins: ReadonlyArray<{ spki: string; label: string }>,
  histories: ReadonlyArray<{ doc: FederationKeyHistoryDocument; label: string }>,
): FederationTrustedKey[] {
  const statements: StatementPayload[] = [];
  const dropped: string[] = [];
  const seenIds = new Set<string>();
  for (const { doc, label } of histories) {
    if (!isRecord(doc) || !Array.isArray(doc.statements)) throw new FederationKeyHistoryError(`${label} is not a federation key-history document (no statements array).`);
    if (doc.hubId !== hubId) throw new FederationKeyHistoryError(`${label} is the key history of hub ${JSON.stringify(doc.hubId)}, not ${hubId}.`);
    if (doc.statementDomain !== FEDERATION_KEY_STATEMENT_DOMAIN) {
      throw new FederationKeyHistoryError(`${label} signs under ${JSON.stringify(doc.statementDomain)}, not ${FEDERATION_KEY_STATEMENT_DOMAIN}.`);
    }
    doc.statements.forEach((stmt: FederationKeyHistoryStatement, j) => {
      const id = isRecord(stmt) && typeof stmt.id === 'string' ? stmt.id : `#${j}`;
      if (seenIds.has(id)) return;
      seenIds.add(id);
      // A statement that does not verify takes no part in the walk, as on the
      // Server: a row is not trust, and a statement the pinned key does not
      // rest on cannot take the pin's own history down.
      const verified = verifyKeyStatement(stmt, hubId);
      if (typeof verified === 'string') dropped.push(`${label}.statements[${j}] (${id}): ${verified}`);
      else statements.push(verified);
    });
  }

  const admission = new Map<string, StatementPayload>();
  for (const st of statements) if (!admission.has(st.subject.spkiSha256)) admission.set(st.subject.spkiSha256, st);
  const publicKeyOf = new Map<string, string>();
  for (const st of statements) {
    publicKeyOf.set(st.subject.spkiSha256, st.subject.publicKey);
    if (st.predecessor) publicKeyOf.set(st.predecessor.spkiSha256, st.predecessor.publicKey);
  }
  const links = new Map<string, string[]>();
  const retiredAt = new Map<string, string>();
  for (const st of statements) {
    if (st.typ !== 'succession' || admission.get(st.subject.spkiSha256) !== st || !st.predecessor) continue;
    const a = st.predecessor.spkiSha256;
    const b = st.subject.spkiSha256;
    links.set(a, [...(links.get(a) ?? []), b]);
    links.set(b, [...(links.get(b) ?? []), a]);
    if (!retiredAt.has(a)) retiredAt.set(a, st.predecessor.retiredAt);
  }

  // A pin the histories list roots a walk through its successions. A pin they
  // do not list (a key from before a change made with neither predecessor
  // setting, which no history names) is trusted on its own, at any time, as a
  // pin is without a history. At least one pin must be listed, or nothing
  // links the histories to a key you hold.
  const listed = pins.filter((p) => publicKeyOf.has(spkiSha256(p.spki)));
  if (listed.length === 0) {
    const named = pins.map((p) => `${p.label} (${spkiSha256(p.spki).slice(0, 16)})`).join(', ');
    const unverified = dropped.length > 0 ? ` ${dropped.length} statement(s) do not verify and take no part: ${dropped.join('; ')}.` : '';
    throw new FederationKeyHistoryError(`${histories.map((h) => h.label).join(', ')}: no key pinned for hub ${hubId} is a key the history given for it admits (${named}), so the history is not linked to anything you hold. Pin a key the history lists: its current key, or one you held before the change.${unverified}`);
  }
  const trusted = new Set<string>();
  const standalone = new Set<string>();
  for (const { spki } of pins) {
    const digest = spkiSha256(spki);
    if (!publicKeyOf.has(digest)) {
      standalone.add(spki);
      continue;
    }
    const queue = [digest];
    while (queue.length > 0) {
      const k = queue.pop();
      if (k === undefined || trusted.has(k)) continue;
      trusted.add(k);
      queue.push(...(links.get(k) ?? []));
    }
  }
  // Newest first, whichever key the walk started from: a first key (no signed
  // activation) is the oldest.
  const linked = [...trusted].flatMap((digest) => {
    const publicKey = publicKeyOf.get(digest);
    // Every trusted digest was reached through publicKeyOf, so none is skipped.
    if (publicKey === undefined) return [];
    return [{
      publicKey,
      activatedAt: admission.get(digest)?.subject.activatedAt ?? null,
      retiredAt: retiredAt.get(digest) ?? null,
    }];
  }).sort((x, y) => (x.activatedAt === y.activatedAt ? 0 : x.activatedAt === null ? 1 : y.activatedAt === null ? -1 : x.activatedAt < y.activatedAt ? 1 : -1));
  return [
    ...linked,
    ...[...standalone].map((publicKey) => ({ publicKey, activatedAt: null, retiredAt: null })),
  ];
}

/**
 * Build the registry from `{ [hubId]: publicKey }` or
 * `[{ hubId, publicKey, history? }]`. Throws `TypeError` naming the entry on
 * any key that is not a federation key, and `FederationKeyHistoryError` (code
 * `FEDERATION_KEY_HISTORY_INVALID`) on a history that is another hub's or
 * admits none of the keys pinned for its hub, so a bad input is refused
 * before any verification runs rather than reported as a signature failure.
 * A statement that does not verify takes no part: the keys it alone would
 * link are not trusted.
 */
export function buildFederationKeyRegistry(
  input: Readonly<Record<string, string>> | ReadonlyArray<FederationKeyEntry>,
): FederationKeyRegistry {
  const entries: ReadonlyArray<{ hubId: string; key: unknown; history: unknown; label: string }> = Array.isArray(input)
    ? (input as ReadonlyArray<FederationKeyEntry>).map((e, i) => ({
        hubId: typeof e?.hubId === 'string' ? e.hubId : '',
        key: e?.publicKey,
        history: e?.history,
        label: `federationKeys[${i}]`,
      }))
    : Object.entries(input as Readonly<Record<string, string>>).map(([hubId, key]) => ({
        hubId,
        key,
        history: undefined,
        label: `federationKeys[${JSON.stringify(hubId)}]`,
      }));
  const byHub = new Map<string, { pins: { spki: string; label: string }[]; histories: { doc: FederationKeyHistoryDocument; label: string }[] }>();
  for (const { hubId, key, history, label } of entries) {
    if (hubId.length === 0) throw new TypeError(`${label} names no hubId.`);
    const spki = typeof key === 'string' ? normalizeFederationKey(key) : null;
    if (spki === null) {
      throw new TypeError(`${label} is not a federation public key: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key of a Server before 4.0.0 (base64 SPKI DER, or base64 of the raw 32 bytes).`);
    }
    const hub = byHub.get(hubId) ?? { pins: [], histories: [] };
    hub.pins.push({ spki, label });
    if (history !== undefined) hub.histories.push({ doc: history as FederationKeyHistoryDocument, label: `${label}.history` });
    byHub.set(hubId, hub);
  }
  const out = new Map<string, ReadonlyArray<FederationTrustedKey>>();
  for (const [hubId, { pins, histories }] of byHub) {
    if (histories.length === 0) {
      out.set(hubId, [...new Set(pins.map((p) => p.spki))].map((publicKey) => ({ publicKey, activatedAt: null, retiredAt: null })));
    } else {
      out.set(hubId, trustedKeysFromHistory(hubId, pins, histories));
    }
  }
  return out;
}

/**
 * RFC 8785 (JCS) canonical JSON, as the Server's `canonicalize` writes it:
 * object keys sorted by code unit, no whitespace, `undefined` members dropped
 * (an array element that is `undefined` serializes as `null`), `-0` as `0`,
 * non-finite numbers as `null`. Numbers take JavaScript's own shortest form,
 * which is what RFC 8785 specifies.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return 'null';
    if (Object.is(value, -0)) return '0';
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalizeJson).join(',') + ']';
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalizeJson(obj[k])).join(',') + '}';
  }
  return 'null';
}

/** The sign-input the Server builds, a colon-joined line under the scheme. */
export function federationSignInput(wire: FederationWire): string {
  return `${wire.scheme}:${wire.recipientHubId}:${wire.method}:${wire.path}:${wire.bodyHash}:${wire.timestamp}:${wire.nonce}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * The `wire` a row payload carries, or null when it carries none. A `wire`
 * that is present but is not an object is returned as `malformed`, so the
 * caller fails it rather than reading an edited row as one with no message.
 */
export function extractFederationWire(payload: Record<string, unknown>): FederationWire | 'malformed' | null {
  if (!('wire' in payload) || payload.wire === undefined) return null;
  const w = payload.wire;
  if (!isRecord(w)) return 'malformed';
  for (const k of ['scheme', 'senderHubId', 'senderPublicKey', 'recipientHubId', 'method', 'path', 'bodyHash', 'timestamp', 'nonce', 'signature'] as const) {
    if (typeof w[k] !== 'string') return 'malformed';
  }
  if (!isRecord(w.body)) return 'malformed';
  return w as unknown as FederationWire;
}

export type FederationWireOutcome =
  /**
   * The hash, the entry's fields and, under a supplied key, the signature all
   * hold. `afterRetirement` (only with `allowAfterRetirement`): the key the
   * message is sealed under was retired, by a succession it signed, before the
   * sender signed the message. The receiver accepts the old key until it
   * revokes the peer, so a publisher process not yet restarted onto the new
   * key sends exactly this for a short gap.
   */
  | { outcome: 'ok'; signatureChecked: boolean; afterRetirement: boolean }
  /** No key was supplied for `senderHubId`; the hash and the entry's fields hold, the signature was not checked. */
  | { outcome: 'unchecked' }
  | { outcome: 'invalid'; detail: string }
  /** A key was supplied but this host cannot compute its algorithm. */
  | { outcome: 'unsupported'; detail: string };

/**
 * Which entry payload fields must equal which body fields, per entry type.
 * The receiver projects these from the message, so a disagreement means the
 * entry says something the sender did not sign.
 */
type Required = boolean | ((payload: Record<string, unknown>) => boolean);

/** A state sync with `kind: "dispute"` projects a dispute event, which carries no state. */
const isDisputeSync = (payload: Record<string, unknown>): boolean => payload.kind === 'dispute';

const FIELD_PAIRS: Readonly<Record<string, ReadonlyArray<readonly [entryField: string, bodyField: string, required: Required]>>> = {
  FEDERATION_STATE_SYNC: [
    ['state', 'state', (p) => !isDisputeSync(p)],
    ['recordType', 'type', false],
    ['disputeId', 'disputeId', isDisputeSync],
    ['action', 'action', isDisputeSync],
  ],
  FEDERATION_SIGNAL_RECEIVED: [['recommendation', 'recommendation', true]],
  FEDERATION_CO_SIGN_RESPONDED: [
    ['recommendation', 'recommendation', true],
    ['state', 'state', true],
    ['outcomeHash', 'outcomeHash', false],
    ['idempotencyKey', 'idempotencyKey', false],
  ],
};

/**
 * The allowance at both edges of a federation key's window, as the Server's
 * receiver recipe gives it. `wire.timestamp` is the clock of the process that
 * signed the message and the window's edges are the sender's database clock,
 * so a message signed within this of a key change is on the right key.
 */
export const FEDERATION_KEY_WINDOW_SKEW_MS = 300_000;

export interface CheckFederationWireOptions {
  /**
   * Accept a message signed by a key its history had already retired (beyond
   * the clock-skew allowance), and count it in `afterRetirement`. A publisher
   * process not yet restarted onto the new key sends exactly this for a short
   * gap, and the receiver accepts the old key until it revokes the peer. Off
   * by default: a retired key signing at any later time is also what a leaked
   * key does.
   */
  allowAfterRetirement?: boolean;
}

/**
 * Check one sealed message against the entry that carries it, and under the
 * sender's key when `keys` has one for `wire.senderHubId`.
 *
 * Runs on an entry that already passed every other check, so `payload` is
 * what the receiver signed. `recordId` is the entry's record; the body names
 * the same record on every message type that carries one, or, on an entry that
 * signs `origin`, the record id `origin` names. When the sender's
 * keys came with a history, the message is placed in a key's window by
 * `wire.timestamp`: the sender signed it, the receiver sealed it under its own
 * signature after holding it to its clock-skew allowance, and it is read from
 * the sender's clock, the clock the history's windows are written by, with
 * {@link FEDERATION_KEY_WINDOW_SKEW_MS} allowed at each edge. The
 * entry's `createdAt` is a column no signature covers, so it places nothing.
 */
export function checkFederationWire(
  entryType: string,
  recordId: string | null,
  payload: Record<string, unknown>,
  wire: FederationWire,
  keys: FederationKeyRegistry | undefined,
  options: CheckFederationWireOptions = {},
): FederationWireOutcome {
  if (wire.scheme !== FEDERATION_WIRE_SCHEME) {
    return { outcome: 'invalid', detail: `Sealed message scheme is ${JSON.stringify(wire.scheme)}, not ${FEDERATION_WIRE_SCHEME}.` };
  }
  const bodyHash = createHash('sha256').update(canonicalizeJson(wire.body), 'utf8').digest('hex');
  if (bodyHash !== wire.bodyHash.toLowerCase()) {
    return { outcome: 'invalid', detail: 'Sealed body does not hash to the bodyHash the sender signed: the body copy was edited after the message was verified.' };
  }
  if (typeof payload.peerHubId === 'string' && payload.peerHubId !== wire.senderHubId) {
    return { outcome: 'invalid', detail: `Entry names peer ${payload.peerHubId}, the sealed message was sent by ${wire.senderHubId}.` };
  }
  // A projection is keyed by its sending Server and the record id that Server
  // named. When the receiver already held that id, the projection lives under
  // a fresh local id and its entries sign `origin`, the sender and the id it
  // sent: the sealed body names `origin.recordId`, not the entry's record.
  // Entries written before `origin` was signed name the entry's own record.
  const origin = payload.origin;
  let expectedRecordId = recordId;
  if (origin !== undefined && origin !== null) {
    if (typeof origin !== 'object' || Array.isArray(origin)) {
      return { outcome: 'invalid', detail: `Entry origin is ${canonicalizeJson(origin)}, not an object naming the sending Server and the record id it sent.` };
    }
    const o = origin as Record<string, unknown>;
    if (typeof o.peerHubId !== 'string' || typeof o.recordId !== 'string') {
      return { outcome: 'invalid', detail: `Entry origin ${canonicalizeJson(origin)} does not name both peerHubId and recordId as strings.` };
    }
    if (o.peerHubId !== wire.senderHubId) {
      return { outcome: 'invalid', detail: `Entry origin names peer ${o.peerHubId}, the sealed message was sent by ${wire.senderHubId}.` };
    }
    expectedRecordId = o.recordId;
  }
  const bodyRecordId = wire.body.recordId;
  const pairs = FIELD_PAIRS[entryType];
  if (pairs !== undefined) {
    // A message of these types is about one record, so a body that names none,
    // or an entry that names none to compare it with, proves nothing.
    if (typeof bodyRecordId !== 'string') {
      return { outcome: 'invalid', detail: `A ${entryType} message must name its record, and the sealed body carries no string recordId.` };
    }
    if (expectedRecordId === null) {
      return { outcome: 'invalid', detail: `A ${entryType} entry carries no record id, so the record the sealed message names (${bodyRecordId}) cannot be compared with it.` };
    }
  }
  if (expectedRecordId !== null && typeof bodyRecordId === 'string' && bodyRecordId.toLowerCase() !== expectedRecordId.toLowerCase()) {
    return {
      outcome: 'invalid',
      detail:
        origin === undefined || origin === null
          ? `Entry is on record ${recordId}, the sealed message names record ${bodyRecordId}.`
          : `Entry origin names record ${expectedRecordId}, the sealed message names record ${bodyRecordId}.`,
    };
  }
  for (const [entryField, bodyField, required] of pairs ?? []) {
    const mine = payload[entryField];
    const theirs = wire.body[bodyField];
    const mineAbsent = mine === undefined || mine === null;
    const theirsAbsent = theirs === undefined || theirs === null;
    if (mineAbsent && theirsAbsent) {
      if (!(typeof required === 'function' ? required(payload) : required)) continue;
      return { outcome: 'invalid', detail: `A ${entryType} entry must carry ${entryField}, and neither the entry nor the sealed message's ${bodyField} does.` };
    }
    if (mineAbsent || theirsAbsent) {
      return {
        outcome: 'invalid',
        detail: mineAbsent
          ? `The sealed message's ${bodyField} is ${canonicalizeJson(theirs)} and the entry carries no ${entryField}: the entry leaves out what the sender signed.`
          : `Entry ${entryField} is ${canonicalizeJson(mine)} and the sealed message carries no ${bodyField}: the entry asserts what the sender did not sign.`,
      };
    }
    if (canonicalizeJson(mine) !== canonicalizeJson(theirs)) {
      return {
        outcome: 'invalid',
        detail: `Entry ${entryField} is ${canonicalizeJson(mine)}, the sealed message's ${bodyField} is ${canonicalizeJson(theirs)}: the entry asserts what the sender did not sign.`,
      };
    }
  }

  const trusted = keys?.get(wire.senderHubId);
  if (trusted === undefined) return { outcome: 'unchecked' };
  const sealed = normalizeFederationKey(wire.senderPublicKey);
  const key = trusted.find((k) => k.publicKey === sealed);
  if (key === undefined) {
    const withHistory = trusted.some((k) => k.activatedAt !== null || k.retiredAt !== null);
    return {
      outcome: 'invalid',
      detail: withHistory
        ? `The sealed senderPublicKey for ${wire.senderHubId} is not a federation key its history links to the key you pinned: the receiver verified this message under a key no succession from your pin reaches. A key listed linked: false sits behind a genesis that named it without its signature; pin it too once its operator confirms it.`
        : `The sealed senderPublicKey for ${wire.senderHubId} is not the federation key supplied for that hub: the receiver verified this message under a key the sender's operator did not give you. If the sender changed its federation key, supply its key history (GET /.well-known/agledger-federation-keys.json on the sender) with the key you pinned.`,
    };
  }
  let afterRetirement = false;
  if (key.activatedAt !== null || key.retiredAt !== null) {
    const at = rfc3339Ms(wire.timestamp);
    if (Number.isNaN(at)) {
      return { outcome: 'invalid', detail: `Sealed message from ${wire.senderHubId} carries timestamp ${JSON.stringify(wire.timestamp)}, which is not an RFC 3339 instant, so it cannot be placed in its key's window.` };
    }
    if (key.activatedAt !== null && at < rfc3339Ms(key.activatedAt) - FEDERATION_KEY_WINDOW_SKEW_MS) {
      return {
        outcome: 'invalid',
        detail: `Sealed message from ${wire.senderHubId} is signed at ${wire.timestamp} under a federation key its history activates at ${key.activatedAt}, more than ${FEDERATION_KEY_WINDOW_SKEW_MS / 1000}s after the sender signed it.`,
      };
    }
    afterRetirement = key.retiredAt !== null && at > rfc3339Ms(key.retiredAt) + FEDERATION_KEY_WINDOW_SKEW_MS;
    if (afterRetirement && options.allowAfterRetirement !== true) {
      return {
        outcome: 'invalid',
        detail: `Sealed message from ${wire.senderHubId} is signed at ${wire.timestamp} under a federation key its history retired at ${key.retiredAt}, more than ${FEDERATION_KEY_WINDOW_SKEW_MS / 1000}s before the sender signed it. A retired key signing is what a leaked key does; if the sender's publisher was only slow to restart onto its new key, pass allowAfterRetirement.`,
      };
    }
  }
  const alg = federationKeyAlgorithm(key.publicKey);
  if (alg === null) {
    return { outcome: 'invalid', detail: `The federation key supplied for ${wire.senderHubId} is not an ML-DSA-87, ES384 or Ed25519 key.` };
  }
  // Checks that need no computation run before this host's capability is asked.
  const signature = federationSignatureBytes(alg, wire.signature);
  if (signature === null || signatureShape(alg, signature) !== 'signature') {
    return { outcome: 'invalid', detail: `Sealed signature from ${wire.senderHubId} is not ${signatureSpelling(alg)} and not all zero, the form a signature under its ${alg.name} federation key takes.` };
  }
  if (!runtimeCanCompute(alg)) {
    return { outcome: 'unsupported', detail: `Sealed message from ${wire.senderHubId} could not be checked: ${cannotCompute(alg)}. Not verified, and not tamper evidence.` };
  }
  const ok = verifySignatureBytes(key.publicKey, Buffer.from(federationSignInput(wire), 'utf8'), signature);
  if (!ok) {
    return { outcome: 'invalid', detail: `Sealed signature from ${wire.senderHubId} does not verify under that hub's federation key over the sign-input the entry seals.` };
  }
  return { outcome: 'ok', signatureChecked: true, afterRetirement };
}

// --- Signatures a Server returns to its peer ---

/** Domain an acknowledgement signature covers. */
export const FEDERATION_ACK_DOMAIN = 'agledger.federation.ack.v1';
/** Domain a co-sign counter-signature covers. */
export const FEDERATION_CO_SIGN_DOMAIN = 'agledger.federation.co-sign.v1';

/** What an acknowledgement acknowledges: a state transition, a signal or a dispute leg. */
export const FEDERATION_ACK_KINDS = ['ack', 'signal', 'dispute'] as const;

/** The members of a co-sign claim, exactly. */
export const FEDERATION_CO_SIGN_CLAIM_FIELDS = ['recordId', 'outcome', 'recommendation', 'outcomeHash', 'state', 'performerHubId', 'validUntil'] as const;

/** A receiving Server's acknowledgement, with the key it is checked under. */
export interface FederationAckInput {
  /** `ack` (a state transition, `value` the state), `signal` (`value` the recommendation) or `dispute` (`value` the action). */
  kind: string;
  /** The record id the peer sent. */
  recordId: string;
  value: string;
  serverTimestamp: string;
  serverSignature: string;
  /** The signing Server's federation key: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key a Server before 4.0.0 held (its signatures are 128 hex characters). */
  signerPublicKey: string;
}

/** A counterparty Server's counter-signature over a co-sign claim. */
export interface FederationCoSignInput {
  /** Exactly the fields in {@link FEDERATION_CO_SIGN_CLAIM_FIELDS}. */
  claim: Record<string, unknown>;
  counterSignature: string;
  /** The counterparty Server's federation key: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key a Server before 4.0.0 held (its signatures are 128 hex characters). */
  signerPublicKey: string;
}

export type FederationSignatureOutcome =
  | { state: 'ok' }
  | { state: 'invalid'; code: 'FEDERATION_SIGNATURE_INVALID'; detail: string }
  /** This host cannot compute the key's algorithm. Nothing was verified. */
  | { state: 'unsupported'; detail: string };

function checkPeerSignature(what: string, signerPublicKey: unknown, signature: unknown, signInput: string): FederationSignatureOutcome {
  const invalid = (detail: string): FederationSignatureOutcome => ({ state: 'invalid', code: 'FEDERATION_SIGNATURE_INVALID', detail });
  const spki = typeof signerPublicKey === 'string' ? normalizeFederationKey(signerPublicKey) : null;
  const alg = spki === null ? null : federationKeyAlgorithm(spki);
  if (spki === null || alg === null) {
    return invalid(`${what} names a signer key that is not a federation key: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key of a Server before 4.0.0.`);
  }
  // Checks that need no computation run before this host's capability is asked.
  const bytes = typeof signature === 'string' ? federationSignatureBytes(alg, signature) : null;
  if (bytes === null || signatureShape(alg, bytes) !== 'signature') return invalid(`${what} is not a signature in the form of its ${alg.name} key: ${signatureSpelling(alg)}, not all zero.`);
  if (!runtimeCanCompute(alg)) return { state: 'unsupported', detail: `${what} cannot be checked: ${cannotCompute(alg)}.` };
  if (!verifySignatureBytes(spki, Buffer.from(signInput, 'utf8'), bytes)) return invalid(`${what} does not verify under the signer's ${alg.name} key.`);
  return { state: 'ok' };
}

/**
 * Verify the acknowledgement a receiving Server returned for a federated
 * transition, signal or dispute leg (`serverSignature`). It covers
 * `agledger.federation.ack.v1:<kind>:<recordId>:<value>:<serverTimestamp>`,
 * so an acknowledgement made for one kind does not verify as another.
 */
export function verifyFederationAck(ack: FederationAckInput): FederationSignatureOutcome {
  const invalid = (detail: string): FederationSignatureOutcome => ({ state: 'invalid', code: 'FEDERATION_SIGNATURE_INVALID', detail });
  if (!isRecord(ack)) return invalid('The acknowledgement is not an object.');
  const { kind, recordId, value, serverTimestamp } = ack;
  if (typeof kind !== 'string' || !(FEDERATION_ACK_KINDS as readonly string[]).includes(kind)) {
    return invalid(`The acknowledgement's kind is ${JSON.stringify(kind)}, not one of ${FEDERATION_ACK_KINDS.join(', ')}.`);
  }
  if (typeof recordId !== 'string' || typeof value !== 'string' || typeof serverTimestamp !== 'string') {
    return invalid('The acknowledgement carries no recordId, value or serverTimestamp string.');
  }
  return checkPeerSignature('The acknowledgement signature', ack.signerPublicKey, ack.serverSignature, `${FEDERATION_ACK_DOMAIN}:${kind}:${recordId}:${value}:${serverTimestamp}`);
}

/**
 * Verify a co-sign counter-signature: the counterparty Server's signature
 * over `agledger.federation.co-sign.v1:` and the RFC 8785 form of the claim.
 * The claim holds exactly the fields in {@link FEDERATION_CO_SIGN_CLAIM_FIELDS}.
 */
export function verifyFederationCoSign(input: FederationCoSignInput): FederationSignatureOutcome {
  const invalid = (detail: string): FederationSignatureOutcome => ({ state: 'invalid', code: 'FEDERATION_SIGNATURE_INVALID', detail });
  if (!isRecord(input) || !isRecord(input.claim)) return invalid('The co-sign input carries no claim object.');
  const keys = Object.keys(input.claim);
  const fields: readonly string[] = FEDERATION_CO_SIGN_CLAIM_FIELDS;
  if (keys.length !== fields.length || !fields.every((f) => f in input.claim)) {
    return invalid(`The co-sign claim holds ${keys.sort().join(', ') || 'no fields'}; it holds exactly ${[...fields].sort().join(', ')}.`);
  }
  return checkPeerSignature('The counter-signature', input.signerPublicKey, input.counterSignature, `${FEDERATION_CO_SIGN_DOMAIN}:${canonicalizeJson(input.claim)}`);
}
