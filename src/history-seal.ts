/**
 * The history seal: what an ML-DSA key signs over everything written under
 * the keys before it.
 *
 * When a Server retires an Ed25519, ES256 or ES384 vault key from a process
 * that signs with ML-DSA, it writes one seal: an RFC 9162 Merkle root over one
 * leaf per chain, each leaf the chain's tip at that moment, in the 56-byte
 * form the batched cadence uses ({@link BATCH_LEAF_FORMAT}). The retirement
 * waits out every write under the retired key first, so nothing that key
 * signs can land above a sealed tip.
 *
 * The seal is one COSE_Sign1 in the key-statement envelope: protected header
 * `{1: alg, 3: cty, 4: kid}` with `cty` = {@link HISTORY_SEAL_CTY}, signed
 * over the RFC 9052 `Sig_structure` with an empty external_aad. Its payload is
 * a deterministic-CBOR map:
 *
 *   typ       'history-seal'
 *   iss       the Server's issuer URL (informational)
 *   seal      the seal's id (a uuid string)
 *   treeSize  how many leaves the root covers
 *   root      bstr of 32 bytes
 *   leaf      the leaf format
 *   subject   { kid, spkiSha256, alg, activatedAt, retiredAt }: the retired key
 *   closure   hex SHA-256 of the closure payload the same retirement signed
 *   iat       epoch seconds, informational
 *
 * The seal and that closure name each other: the closure carries
 * `history: { seal, root, treeSize }`, and both are signed by one key.
 *
 * What a verifier does with it, on a walk that trusts an ML-DSA key: every
 * entry signed by a classical key must sit at or below its chain's leaf in the
 * seal that covers that key, and the chain's entry at the sealed position must
 * be the one the leaf names. A classical signature alone then proves nothing;
 * the ML-DSA-signed root does. The seal that covers a key is its own, or, for
 * a key retired before any seal was written, the first seal written after its
 * retirement (every seal covers every chain's tip). A classical key no seal
 * covers is reported as unsealed.
 *
 * A walk that trusts no ML-DSA key (an install that signs with ES384
 * throughout, or a verification with no `trustAnchors`) writes no seal and is
 * held to none.
 */
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { BATCH_LEAF_FORMAT, batchLeafBytes } from './batch.js';
import { STRICT_CBOR_DECODE } from './cbor-strict.js';
import { placeInKeyWindow, type KeyRegistry } from './chain.js';
import { STATEMENT_COSE_ALG, decodeSign1, isPostQuantumKey, sigStructure, spkiSha256, type KeyTrust } from './key-statements.js';
import { instantMs } from './instant.js';
import {
  describeUnsupportedAlgorithm,
  resolveKeyAlgorithm,
  resolveKeyAlgorithmOrHostRefused,
  rfc9162LeafHash,
  runtimeCanCompute,
  signatureShape,
  verifyRfc9162Inclusion,
  verifySignatureBytes,
} from './primitives.js';

/** COSE content type (header label 3) of a signed history seal. */
export const HISTORY_SEAL_CTY = 'application/vnd.agledger.history-seal+cbor';

/** The chain key the platform-ops chain's leaf carries. */
export const PLATFORM_OPS_CHAIN_KEY = '00000000-0000-0000-0000-000000000000';

const HEX64 = /^[0-9a-f]{64}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const INSTANT_US = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

/** A history seal as an artifact carries it: an export's `exportMetadata.historySeals[]`, a dump's `vault_history_seals.ndjson` row. */
export interface HistorySealInput {
  id: string;
  /** The key whose retirement wrote the seal. */
  retiredKeyId: string;
  signingKeyId: string;
  /** The signed seal, base64 or bytes. */
  coseSign1: string | Uint8Array;
  /** When the Server stored the seal: what its key's window is held to. */
  createdAt?: string | null;
  /** The `treeSize` beside the seal, bound to the signed one when given. */
  treeSize?: number;
  /** The `rootHash` beside the seal (lowercase hex), bound to the signed root when given. */
  rootHash?: string;
}

/** One chain's inclusion proof in one seal: an export's `historySeals[].proof`, a dump's `vault_history_seal_leaves.ndjson` row. */
export interface HistorySealProofInput {
  leaf: { chainKey: string; chainPosition: number; entryHash: string };
  leafIndex: number;
  /** Lowercase hex sibling hashes, from the leaf to the root. */
  auditPath: readonly string[];
}

export interface HistorySealVerdict {
  id: string;
  /** `ok`: decodes, is bound to its closure and verifies under an anchored ML-DSA key. `unsupported`: this host cannot compute its key's algorithm. */
  state: 'ok' | 'unsupported' | 'invalid';
  detail: string;
  /** The retired key the seal names, or the key it is filed for when its payload does not decode. */
  subjectKeyId: string | null;
  /** The retirement the seal signs for that key. */
  subjectRetiredAt: string | null;
  treeSize: number | null;
  /** The signed root, lowercase hex. */
  root: string | null;
  signingKeyId: string | null;
}

interface HistorySealPayload {
  seal: string;
  treeSize: number;
  root: string;
  leaf: string;
  subject: { kid: string; spkiSha256: string; alg: string; activatedAt: string; retiredAt: string };
  closure: string | null;
}

function decodeHistorySealPayload(bytes: Uint8Array): HistorySealPayload | null {
  let raw: unknown;
  try {
    raw = cborDecode(bytes, { ...STRICT_CBOR_DECODE, useMaps: false });
    if (Buffer.compare(Buffer.from(cborEncode(raw, rfc8949EncodeOptions)), Buffer.from(bytes)) !== 0) return null;
  } catch {
    return null;
  }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) return null;
  const r = raw as Record<string, unknown>;
  const { typ, iss, seal, treeSize, root, leaf, subject, closure, iat } = r;
  if (typ !== 'history-seal' || typeof iss !== 'string' || typeof seal !== 'string'
    || typeof treeSize !== 'number' || !Number.isSafeInteger(treeSize) || treeSize < 0
    || !(root instanceof Uint8Array) || root.length !== 32
    || typeof leaf !== 'string' || typeof iat !== 'number' || !Number.isInteger(iat)
    || (closure !== undefined && (typeof closure !== 'string' || !HEX64.test(closure)))
    || Object.keys(r).length !== (closure === undefined ? 8 : 9)) {
    return null;
  }
  if (subject === null || typeof subject !== 'object' || Array.isArray(subject) || subject instanceof Uint8Array) return null;
  const s = subject as Record<string, unknown>;
  const { kid, spkiSha256: digest, alg, activatedAt, retiredAt } = s;
  if (typeof kid !== 'string' || !HEX16.test(kid) || typeof digest !== 'string' || !HEX64.test(digest) || digest.slice(0, 16) !== kid
    || typeof alg !== 'string' || typeof activatedAt !== 'string' || !INSTANT_US.test(activatedAt)
    || typeof retiredAt !== 'string' || !INSTANT_US.test(retiredAt) || Object.keys(s).length !== 5) {
    return null;
  }
  return {
    seal,
    treeSize,
    root: Buffer.from(root).toString('hex'),
    leaf,
    subject: { kid, spkiSha256: digest, alg, activatedAt, retiredAt },
    closure: closure ?? null,
  };
}

/**
 * Judge one history seal against the keys the artifact's entries are verified
 * with (after `applyKeyTrust`) and the walk that anchored them. Never throws
 * on a malformed seal: it is `invalid`, with the reason.
 */
export function judgeHistorySeal(seal: HistorySealInput, keys: KeyRegistry, trust: KeyTrust): HistorySealVerdict {
  const id = typeof seal?.id === 'string' ? seal.id : '';
  const signingKeyId = typeof seal?.signingKeyId === 'string' ? seal.signingKeyId : null;
  const verdict = (state: HistorySealVerdict['state'], detail: string, payload: HistorySealPayload | null = null): HistorySealVerdict => ({
    id,
    state,
    detail,
    // A seal that does not decode still counts against the key it is filed for.
    subjectKeyId: payload?.subject.kid ?? (typeof seal?.retiredKeyId === 'string' ? seal.retiredKeyId : null),
    subjectRetiredAt: payload?.subject.retiredAt ?? null,
    treeSize: payload?.treeSize ?? null,
    root: payload?.root ?? null,
    signingKeyId,
  });
  if (id === '' || signingKeyId === null) return verdict('invalid', 'The history seal carries no id or no signingKeyId.');
  const sign1 = decodeSign1(seal.coseSign1);
  if (sign1 === null) return verdict('invalid', `History seal ${id} does not decode as a tagged COSE_Sign1.`);
  if (sign1.cty !== HISTORY_SEAL_CTY) return verdict('invalid', `History seal ${id} is not signed as a history seal (content type ${JSON.stringify(sign1.cty)}).`);
  const payload = decodeHistorySealPayload(sign1.payloadBstr);
  if (payload === null) return verdict('invalid', `History seal ${id}'s payload does not decode as a history seal.`);
  const bad = (detail: string): HistorySealVerdict => verdict('invalid', detail, payload);
  if (sign1.kid !== signingKeyId) return bad(`History seal ${id} is filed under key ${signingKeyId} and its signed kid is ${sign1.kid ?? 'absent'}.`);
  if (payload.seal.toLowerCase() !== id.toLowerCase()) return bad(`History seal ${id} signs the id ${payload.seal}.`);
  if (payload.leaf !== BATCH_LEAF_FORMAT) return bad(`History seal ${id} names the leaf format ${JSON.stringify(payload.leaf)}; this verifier reads ${BATCH_LEAF_FORMAT}.`);
  if (typeof seal.retiredKeyId !== 'string' || seal.retiredKeyId !== payload.subject.kid) {
    return bad(`History seal ${id} is filed for key ${String(seal.retiredKeyId)} and signs the retirement of ${payload.subject.kid}.`);
  }
  if (seal.treeSize !== undefined && seal.treeSize !== payload.treeSize) return bad(`History seal ${id}'s treeSize is ${seal.treeSize} beside it and ${payload.treeSize} signed.`);
  if (seal.rootHash !== undefined && (typeof seal.rootHash !== 'string' || seal.rootHash.toLowerCase() !== payload.root)) {
    return bad(`History seal ${id}'s rootHash differs from the root it signs.`);
  }

  // The retired key: the one the artifact holds under that id, and a classical one.
  const subject = keys.get(payload.subject.kid);
  if (subject && spkiSha256(subject.spkiBase64) !== payload.subject.spkiSha256) {
    return bad(`History seal ${id} names key ${payload.subject.kid} with another fingerprint than the key this artifact carries under that id.`);
  }
  if (payload.subject.alg.startsWith('ML-DSA') || (subject && isPostQuantumKey(subject.spkiBase64))) {
    return bad(`History seal ${id} seals ${payload.subject.kid}, an ML-DSA key; a seal covers what an Ed25519, ES256 or ES384 key signed.`);
  }

  // The closure the same retirement signed, bound both ways and signed by the same key.
  if (payload.closure === null) return bad(`History seal ${id} names no closure, so nothing ties it to the retirement of ${payload.subject.kid}.`);
  const closure = (trust.closures.get(payload.subject.spkiSha256) ?? []).find((c) => c.digest === payload.closure);
  if (!closure) {
    return bad(`History seal ${id} names a closure of ${payload.subject.kid} (payload digest ${payload.closure.slice(0, 16)}...) that is not among the closures of that key this walk counts.`);
  }
  if (closure.history === null || closure.history.seal.toLowerCase() !== id.toLowerCase()
    || closure.history.root !== payload.root || closure.history.treeSize !== payload.treeSize) {
    return bad(`History seal ${id} names a closure of ${payload.subject.kid} that does not name this seal, its root and its tree size back.`);
  }
  if (closure.endorserKeyId !== signingKeyId) {
    return bad(`History seal ${id} is signed by ${signingKeyId}, and the closure it names is signed by ${closure.endorserKeyId}; one retirement signs both with one key.`);
  }
  if (closure.retiredAt !== payload.subject.retiredAt) {
    return bad(`History seal ${id} dates ${payload.subject.kid}'s retirement ${payload.subject.retiredAt}, and the closure it names dates it ${closure.retiredAt}.`);
  }

  const key = keys.get(signingKeyId);
  if (!key) return bad(`No public key is available for history seal ${id}'s signing key ${signingKeyId}.`);
  // An ML-DSA key this host refused to load is a host refusal, as it is for
  // an entry's key, not a key of another type.
  const algorithm = resolveKeyAlgorithmOrHostRefused(key.spkiBase64);
  if (typeof algorithm !== 'object' || !algorithm.name.startsWith('ML-DSA')) {
    return bad(`History seal ${id} is signed by ${signingKeyId}, which is not an ML-DSA key; only an ML-DSA signature seals what classical keys signed.`);
  }
  // Checks that need no computation run before this host's capability or the
  // key's undecided trust is asked, so they read the same on every host.
  if (algorithm.verifiable) {
    if (sign1.alg !== STATEMENT_COSE_ALG[algorithm.name]) return bad(`History seal ${id}'s protected-header alg is not the one key ${signingKeyId} (${algorithm.name}) signs under.`);
    if (signatureShape(algorithm, sign1.signature) !== 'signature') {
      return bad(`History seal ${id}'s signature is not a signature under key ${signingKeyId} (${algorithm.name}): all zero, or not ${algorithm.signatureLength} bytes.`);
    }
  }
  if (key.trust === 'undecided' || !algorithm.verifiable || !runtimeCanCompute(algorithm)) {
    return verdict('unsupported', `History seal ${id}'s key ${signingKeyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}`, payload);
  }
  if (key.trust !== 'anchored') return bad(`History seal ${id}'s key ${signingKeyId} is not linked by any signed key statement to a pinned trust anchor.`);
  const placed = placeInKeyWindow(key, seal.createdAt, `History seal ${id}`);
  if (placed.placement !== 'inside') {
    return bad('detail' in placed ? placed.detail : `History seal ${id} was written outside key ${signingKeyId}'s window.`);
  }
  if (!verifySignatureBytes(key.spkiBase64, sigStructure(sign1.protectedBstr, sign1.payloadBstr), sign1.signature)) {
    return bad(`History seal ${id}'s signature does not verify under key ${signingKeyId}.`);
  }
  return verdict('ok', `History seal ${id} verifies under key ${signingKeyId} and seals what ${payload.subject.kid} signed until ${payload.subject.retiredAt}.`, payload);
}

/** How the seals of an artifact cover one classical signing key. */
export type HistorySealCover =
  | { state: 'sealed'; seal: HistorySealVerdict }
  | { state: 'invalid'; detail: string }
  | { state: 'unsupported'; detail: string }
  | { state: 'unsealed'; detail: string };

/** The seals of one artifact, judged, and which seal covers which key. */
export interface HistorySealPlan {
  /** Every seal the artifact carries, judged, by id (lowercase). */
  seals: ReadonlyMap<string, HistorySealVerdict>;
  /**
   * How a signing key's entries are covered, or null when the key is held to
   * no seal: an ML-DSA key, an unknown key, or any key on a walk that trusts
   * no ML-DSA key.
   */
  coverOf(keyId: string): HistorySealCover | null;
}

/**
 * Judge the seals an artifact carries and decide which one covers each
 * classical key. `trust` is the key walk; null (no `trustAnchors`) holds no
 * key to any seal.
 */
export function planHistorySeals(seals: readonly HistorySealInput[], keys: KeyRegistry, trust: KeyTrust | null): HistorySealPlan {
  const judged = new Map<string, HistorySealVerdict>();
  const bytesOf = new Map<string, string>();
  if (trust !== null) {
    for (const seal of seals) {
      const v = judgeHistorySeal(seal, keys, trust);
      const id = v.id.toLowerCase();
      // Anything that is neither a string nor bytes is already `invalid` above; it only needs a spelling to compare.
      const raw: unknown = seal?.coseSign1;
      const bytes = typeof raw === 'string' ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString('base64') : `?${String(raw)}`;
      if (judged.has(id) && bytesOf.get(id) !== bytes) {
        judged.set(id, { ...v, state: 'invalid', detail: `History seal ${v.id} is listed twice with different bytes.` });
      } else if (!judged.has(id)) {
        judged.set(id, v);
        bytesOf.set(id, bytes);
      }
    }
  }
  const applies = trust !== null && [...keys.values()].some((k) => k.trust === 'anchored' && isPostQuantumKey(k.spkiBase64));
  // Seals that hold, earliest retirement first: the order a key with no seal
  // of its own is matched against.
  const holding = [...judged.values()]
    .filter((v) => v.state === 'ok' && v.subjectRetiredAt !== null)
    .sort((a, b) => instantMs(a.subjectRetiredAt ?? '') - instantMs(b.subjectRetiredAt ?? ''));
  const cache = new Map<string, HistorySealCover | null>();
  const decide = (keyId: string): HistorySealCover | null => {
    const key = keys.get(keyId);
    if (!applies || !key || key.trust !== 'anchored') return null;
    const algorithm = resolveKeyAlgorithm(key.spkiBase64);
    if (typeof algorithm !== 'object' || isPostQuantumKey(key.spkiBase64)) return null;
    const own = [...judged.values()].filter((v) => v.subjectKeyId === keyId);
    const ownOk = own.find((v) => v.state === 'ok');
    if (ownOk) return { state: 'sealed', seal: ownOk };
    const ownBad = own.find((v) => v.state === 'invalid') ?? own[0];
    if (ownBad) return { state: ownBad.state === 'unsupported' ? 'unsupported' : 'invalid', detail: ownBad.detail };
    if (typeof key.retiredAt !== 'string' || key.retiredAt === '') {
      return {
        state: 'unsealed',
        detail: `Key ${keyId} (${algorithm.name}) has no retirement signed by an ML-DSA key and no history seal. Until it is retired from a process that signs with ML-DSA, what it signed rests on its ${algorithm.name} signatures alone. Retire it on the Server and take the export again.`,
      };
    }
    const retired = instantMs(key.retiredAt);
    const later = holding.find((v) => instantMs(v.subjectRetiredAt ?? '') >= retired);
    if (later) return { state: 'sealed', seal: later };
    return {
      state: 'unsealed',
      detail: `Key ${keyId} (${algorithm.name}) was retired ${key.retiredAt}, and this artifact carries no history seal written at or after that. What it signed rests on its ${algorithm.name} signatures alone.`,
    };
  };
  return {
    seals: judged,
    coverOf(keyId: string): HistorySealCover | null {
      if (!cache.has(keyId)) cache.set(keyId, decide(keyId));
      return cache.get(keyId) ?? null;
    },
  };
}

/** One chain's leaf in one seal, once its proof reaches the signed root. */
export type HistorySealLeaf =
  | { state: 'ok'; chainPosition: number; entryHash: string }
  | { state: 'missing' }
  | { state: 'invalid'; detail: string };

/**
 * Resolve a chain's leaf in a seal whose verdict is `ok`: the proof must be
 * for this chain and reach the signed root. `proof` is null or undefined when
 * the artifact carries none for this chain (the seal has no leaf for it).
 */
export function resolveHistorySealLeaf(seal: HistorySealVerdict, chainKey: string, proof: HistorySealProofInput | null | undefined): HistorySealLeaf {
  if (proof === null || proof === undefined) return { state: 'missing' };
  const bad = (detail: string): HistorySealLeaf => ({ state: 'invalid', detail });
  const leaf = (proof as { leaf?: unknown }).leaf;
  if (typeof proof !== 'object' || leaf === null || typeof leaf !== 'object') return bad(`History seal ${seal.id}'s proof is not { leaf, leafIndex, auditPath }.`);
  const { chainKey: named, chainPosition, entryHash } = leaf as Record<string, unknown>;
  if (typeof named !== 'string' || typeof chainKey !== 'string' || named.toLowerCase() !== chainKey.toLowerCase()) {
    return bad(`History seal ${seal.id}'s proof is for chain ${String(named)}, not this chain (${String(chainKey)}).`);
  }
  const bytes = typeof chainPosition === 'number' && typeof entryHash === 'string' ? batchLeafBytes(named.toLowerCase(), chainPosition, entryHash) : null;
  if (bytes === null || typeof chainPosition !== 'number' || typeof entryHash !== 'string') {
    return bad(`History seal ${seal.id}'s leaf for this chain is not a chain key, a position and a 64-character lowercase hex entry hash.`);
  }
  if (seal.treeSize === null || seal.root === null) return bad(`History seal ${seal.id} carries no signed tree size or root.`);
  if (!Number.isSafeInteger(proof.leafIndex) || proof.leafIndex < 0 || proof.leafIndex >= seal.treeSize) {
    return bad(`History seal ${seal.id}'s proof names leaf ${String(proof.leafIndex)}, outside the ${seal.treeSize} leaves it signs.`);
  }
  const hashes: unknown = proof.auditPath;
  if (!Array.isArray(hashes) || !hashes.every((h): h is string => typeof h === 'string' && HEX64.test(h))) {
    return bad(`History seal ${seal.id}'s auditPath is not an array of 64-character lowercase hex hashes.`);
  }
  const path = hashes.map((h) => new Uint8Array(Buffer.from(h, 'hex')));
  if (!verifyRfc9162Inclusion(rfc9162LeafHash(bytes), proof.leafIndex, seal.treeSize, path, new Uint8Array(Buffer.from(seal.root, 'hex')))) {
    return bad(`History seal ${seal.id}'s proof does not reach the root it signs from this chain's leaf.`);
  }
  return { state: 'ok', chainPosition, entryHash };
}
