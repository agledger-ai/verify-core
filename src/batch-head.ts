/**
 * Verifying a signed batch head (see `batch.ts` for the cadence).
 *
 * A head is one COSE_Sign1 under a vault key, in the key-statement envelope:
 * protected header `{1: alg, 3: cty, 4: kid}` with `cty` =
 * {@link BATCH_HEAD_CTY}, signed over the RFC 9052 `Sig_structure` with an
 * empty external_aad. Its payload is a deterministic-CBOR map of exactly
 * seven members:
 *
 *   typ       'batch-head'
 *   iss       the Server's issuer URL (informational)
 *   batch     the head's id (a uuid string)
 *   treeSize  how many leaves the root covers
 *   root      bstr of 32 bytes: the RFC 9162 root over the leaves in index order
 *   leaf      the leaf format, {@link BATCH_LEAF_FORMAT}
 *   iat       epoch seconds, informational
 *
 * The head's key can differ from the key the entries it covers name. It is
 * resolved, anchored and held to its window like an entry's key, at the
 * head's own write time.
 */
import { STRICT_CBOR_DECODE } from './cbor-strict.js';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { BATCH_HEAD_CTY, BATCH_LEAF_FORMAT, type BatchHeadRegistry, type BatchHeadVerdict } from './batch.js';
import { distrustAccounts, placeInKeyWindow, type KeyRegistry } from './chain.js';
import { STATEMENT_COSE_ALG, decodeSign1, sigStructure } from './key-statements.js';
import { describeUnsupportedAlgorithm, resolveKeyAlgorithmOrHostRefused, runtimeCanCompute, signatureShape, verifySignatureBytes } from './primitives.js';

/** A batch head as an artifact carries it. */
export interface BatchHeadInput {
  /** The head's id: an export's `batchHeads[].id`, a dump row's `id`. */
  id: string;
  signingKeyId: string;
  /** The signed head, base64 or bytes. */
  coseSign1: string | Uint8Array;
  /** When the Server stored the head: what its key's window is held to. */
  createdAt?: string | null;
  /** A dump row's `tree_size` column, bound to the signed `treeSize` when given. */
  treeSize?: number;
  /** A dump row's `root_hash` column (lowercase hex), bound to the signed `root` when given. */
  rootHash?: string;
}

interface BatchHeadPayload {
  batch: string;
  treeSize: number;
  root: string;
  leaf: string;
}

/** The payload, or null when the bytes are not the canonical encoding of a head. */
function decodeBatchHeadPayload(bytes: Uint8Array): BatchHeadPayload | null {
  let raw: unknown;
  try {
    raw = cborDecode(bytes, { ...STRICT_CBOR_DECODE, useMaps: false });
    if (Buffer.compare(Buffer.from(cborEncode(raw, rfc8949EncodeOptions)), Buffer.from(bytes)) !== 0) return null;
  } catch {
    return null;
  }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) return null;
  const r = raw as Record<string, unknown>;
  const { typ, iss, batch, treeSize, root, leaf, iat } = r;
  if (typ !== 'batch-head' || typeof iss !== 'string' || typeof batch !== 'string'
    || typeof treeSize !== 'number' || !Number.isSafeInteger(treeSize) || treeSize < 0
    || !(root instanceof Uint8Array) || root.length !== 32
    || typeof leaf !== 'string' || typeof iat !== 'number' || !Number.isInteger(iat)
    || Object.keys(r).length !== 7) {
    return null;
  }
  return { batch, treeSize, root: Buffer.from(root).toString('hex'), leaf };
}

/**
 * Judge one batch head against the keys the artifact's entries are verified
 * with (after `applyKeyTrust`, when a walk ran). Never throws on a malformed
 * head: it is `invalid`, with the reason.
 */
export function judgeBatchHead(head: BatchHeadInput, keys: KeyRegistry): BatchHeadVerdict {
  const id = typeof head?.id === 'string' ? head.id : '';
  const signingKeyId = typeof head?.signingKeyId === 'string' ? head.signingKeyId : null;
  const verdict = (state: BatchHeadVerdict['state'], detail: string, payload: BatchHeadPayload | null = null): BatchHeadVerdict => ({
    id,
    state,
    detail,
    treeSize: payload?.treeSize ?? null,
    root: payload?.root ?? null,
    signingKeyId,
  });
  if (id === '' || signingKeyId === null) return verdict('invalid', 'The batch head carries no id or no signingKeyId.');
  const sign1 = decodeSign1(head.coseSign1);
  if (sign1 === null) return verdict('invalid', `Batch head ${id} does not decode as a tagged COSE_Sign1.`);
  if (sign1.cty !== BATCH_HEAD_CTY) return verdict('invalid', `Batch head ${id} is not signed as a batch head (content type ${JSON.stringify(sign1.cty)}).`);
  const payload = decodeBatchHeadPayload(sign1.payloadBstr);
  if (payload === null) return verdict('invalid', `Batch head ${id}'s payload does not decode as a batch head.`);
  if (sign1.kid !== signingKeyId) {
    return verdict('invalid', `Batch head ${id} is filed under key ${signingKeyId} and its signed kid is ${sign1.kid ?? 'absent'}.`, payload);
  }
  if (payload.batch.toLowerCase() !== id.toLowerCase()) {
    return verdict('invalid', `Batch head ${id} signs the id ${payload.batch}.`, payload);
  }
  if (payload.leaf !== BATCH_LEAF_FORMAT) {
    return verdict('invalid', `Batch head ${id} names the leaf format ${JSON.stringify(payload.leaf)}; this verifier reads ${BATCH_LEAF_FORMAT}.`, payload);
  }
  if (head.treeSize !== undefined && head.treeSize !== payload.treeSize) {
    return verdict('invalid', `Batch head ${id}'s tree_size column is ${head.treeSize} and it signs ${payload.treeSize}.`, payload);
  }
  if (head.rootHash !== undefined && (typeof head.rootHash !== 'string' || head.rootHash.toLowerCase() !== payload.root)) {
    return verdict('invalid', `Batch head ${id}'s root_hash column differs from the root it signs.`, payload);
  }

  const key = keys.get(signingKeyId);
  if (!key) return verdict('invalid', `No public key is available for batch head ${id}'s signing key ${signingKeyId}.`, payload);
  const withKey = (state: BatchHeadVerdict['state'], detail: string): BatchHeadVerdict => ({ ...verdict(state, detail, payload), keySource: key.source });
  // A key whose bytes declare Ed25519 or ML-DSA and that this host refused to
  // load is a host refusal, as it is for an entry's key, not a malformed key.
  const algorithm = resolveKeyAlgorithmOrHostRefused(key.spkiBase64);
  if (typeof algorithm !== 'object') {
    return withKey(algorithm === 'unrecognized' ? 'unsupported' : 'invalid', `Batch head ${id}'s key ${signingKeyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}`);
  }
  // Names compare without case, as they do for an entry's key.
  if (typeof key.algorithm === 'string' && key.algorithm.toLowerCase() !== algorithm.name.toLowerCase()) {
    return withKey('invalid', `The key registry declares algorithm=${key.algorithm} for key ${signingKeyId}, but the key material is ${algorithm.name}.`);
  }
  // Before the alg label: a key this build cannot compute is not verified,
  // and that is not tamper evidence, whatever label its head carries.
  if (!algorithm.verifiable) {
    return withKey('unsupported', `Batch head ${id}'s key ${signingKeyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}`);
  }
  // Checks that need no computation run before this host's capability or the
  // key's undecided trust is asked, so they read the same on every host.
  if (sign1.alg !== STATEMENT_COSE_ALG[algorithm.name]) {
    return withKey('invalid', `Batch head ${id}'s protected-header alg is not the one key ${signingKeyId} (${algorithm.name}) signs under.`);
  }
  if (signatureShape(algorithm, sign1.signature) !== 'signature') {
    return withKey('invalid', `Batch head ${id}'s signature is not a signature under key ${signingKeyId} (${algorithm.name}): all zero, or not ${algorithm.signatureLength} bytes.`);
  }
  if (key.trust === 'undecided') {
    return withKey('unsupported', `Batch head ${id}'s key ${signingKeyId} is linked to a pinned anchor only through a key statement signed under an algorithm this host cannot compute, and ${describeUnsupportedAlgorithm(key.spkiBase64)}`);
  }
  if (!runtimeCanCompute(algorithm)) {
    return withKey('unsupported', `Batch head ${id}'s key ${signingKeyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}`);
  }
  // The distrust entry accounts for a head its key signed before a trusted
  // key retired it; the signature below still has to verify.
  const accounted = distrustAccounts(key, head.createdAt);
  if (!accounted) {
    if (key.trust === 'unanchored') {
      return withKey('invalid', `Batch head ${id}'s key ${signingKeyId} is not linked by any signed key statement to a pinned trust anchor.`);
    }
    const placed = placeInKeyWindow(key, head.createdAt, `Batch head ${id}`);
    // `accounted` is what `distrustAccounts` answered above, so it cannot be
    // reached here; it is refused rather than read as inside the window.
    if (placed.placement !== 'inside') {
      return withKey('invalid', 'detail' in placed ? placed.detail : `Batch head ${id} was written outside key ${signingKeyId}'s window.`);
    }
  }
  if (!verifySignatureBytes(key.spkiBase64, sigStructure(sign1.protectedBstr, sign1.payloadBstr), sign1.signature)) {
    return withKey('invalid', `Batch head ${id}'s signature does not verify under key ${signingKeyId}.`);
  }
  return accounted
    ? withKey('accounted', `Batch head ${id} verifies under key ${signingKeyId}, which distrustedKeys names, and was written in the span that entry and the key's trusted retirement account for. It attests nothing.`)
    : withKey('ok', `Batch head ${id} verifies under key ${signingKeyId}.`);
}

/**
 * Judge every head an artifact carries and index them by id (lowercase). A
 * head listed twice under one id with different bytes is `invalid`: nothing
 * says which one the entries mean.
 */
export function buildBatchHeadRegistry(heads: readonly BatchHeadInput[], keys: KeyRegistry): BatchHeadRegistry {
  const out = new Map<string, BatchHeadVerdict>();
  const bytesOf = new Map<string, string>();
  for (const head of heads) {
    const judged = judgeBatchHead(head, keys);
    const id = judged.id.toLowerCase();
    const bytes = typeof head?.coseSign1 === 'string' ? head.coseSign1 : Buffer.from(head?.coseSign1 ?? []).toString('base64');
    if (out.has(id) && bytesOf.get(id) !== bytes) {
      out.set(id, { ...judged, state: 'invalid', detail: `Batch head ${judged.id} is listed twice with different bytes.` });
      continue;
    }
    if (!out.has(id)) {
      out.set(id, judged);
      bytesOf.set(id, bytes);
    }
  }
  return out;
}
