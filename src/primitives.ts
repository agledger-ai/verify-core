/**
 * Self-contained crypto + canonicalization primitives.
 *
 * Mirrors what the AGLedger Server does when it signs and chains entries:
 *   - COSE_Sign1 verify (RFC 9052 §4.4), the envelope the Server signs
 *   - RFC 9162 §2.1 Merkle tree, for SCITT Receipts and the org_admin_reads
 *     log alike
 *
 * Re-implemented here (not imported from any Server or SDK code) so the
 * verifier has zero Server dependency, the load-bearing property of an offline
 * auditor: it runs no Server code, so a Server that holds no key you
 * trust cannot make it return a `trusted` verdict: that needs `trustAnchors`
 * linking the signing keys to a key you pinned.
 * The only runtime dependency is `cborg`, a general-purpose CBOR library (not
 * AGLedger code), and Node's built-in `crypto`. No network, no filesystem.
 *
 * If the Server-side primitives ever change shape, both implementations must be
 * updated together; the conformance corpus (real Server output) is the
 * regression net that catches divergence.
 */
import { createPublicKey, getFips, hash, verify } from 'node:crypto';
import { ML_DSA_44_KAT, ML_DSA_65_KAT, ML_DSA_87_KAT } from './ml-dsa-kats.js';
import { STRICT_CBOR_DECODE } from './cbor-strict.js';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';

// --- SHA-256 ---

/** sha256 over arbitrary bytes -> lowercase hex. */
export function sha256Hex(bytes: Buffer | Uint8Array): string {
  return hash('sha256', bytes, 'hex');
}

/** sha256 over a string (UTF-8) -> lowercase hex. */
export function sha256HexString(s: string): string {
  return hash('sha256', s, 'hex');
}

// --- Key-bound algorithm resolution ---

/**
 * What a verification key's SPKI AlgorithmIdentifier says about how its
 * signatures must be checked. Derived from the TRUSTED key material, never
 * from the protected header (attacker-controlled at dispatch time, since the
 * signature has not been checked yet): the header's `alg` is asserted EQUAL
 * to the key's expectation, it never selects the code path. The table is
 * restricted to asymmetric signature algorithms by construction; a COSE MAC
 * label (e.g. 5, HMAC-256/256) can never match any entry, so the published
 * public key can never be repurposed as a MAC key.
 */
export interface KeyAlgorithm {
  /** Registry name, matching the algorithm names the Server's key registry uses. */
  name: string;
  /** COSE `alg` values (protected header label 1) acceptable for this key. */
  coseAlgs: readonly number[];
  /** Raw signature length; also the length of the all-zero unsigned sentinel. */
  signatureLength: number;
  /** Whether THIS build can compute the algorithm (Ed25519, ES256, ES384 and ML-DSA today). */
  verifiable: boolean;
  /** Node `asymmetricKeyType` the key material must carry. */
  nodeKeyType: 'ed25519' | 'ec' | 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';
  /** OpenSSL curve name from `asymmetricKeyDetails.namedCurve` (EC only). */
  namedCurve: string | null;
  /**
   * Digest passed as the FIRST POSITIONAL argument to node:crypto verify().
   * Part of algorithm identity (RFC 9053 §2.1 fixes SHA-256 to ES256 and
   * SHA-384 to ES384), not a
   * caller choice: passing null for an EC key silently gets Node's
   * key-type-dispatched fallback, so the dispatcher refuses that combination.
   */
  digest: 'sha256' | 'sha384' | null;
  /** Signature encoding for ECDSA (COSE requires raw r||s, not DER). */
  dsaEncoding: 'ieee-p1363' | null;
}

/**
 * COSE alg code points per key type. Both the original and the RFC 9864
 * fully-specified registrations are accepted where assigned, so a producer
 * moving from `-8` (EdDSA) to `-19` (Ed25519) does not read as tampering.
 */
// Entries are frozen because resolveKeyAlgorithm returns them by reference:
// a consumer mutating verifiable/digest/dsaEncoding would silently change
// global dispatch for every subsequent verification in the process.
const KEY_ALGORITHMS: Record<string, KeyAlgorithm> = {
  ed25519: Object.freeze({ name: 'Ed25519', coseAlgs: Object.freeze([-8, -19]), signatureLength: 64, verifiable: true, nodeKeyType: 'ed25519', namedCurve: null, digest: null, dsaEncoding: null } as const),
  'ec:prime256v1': Object.freeze({ name: 'ES256', coseAlgs: Object.freeze([-7, -9]), signatureLength: 64, verifiable: true, nodeKeyType: 'ec', namedCurve: 'prime256v1', digest: 'sha256', dsaEncoding: 'ieee-p1363' } as const),
  // ES384 keeps the one label the Server writes, -35: dispatch is bound to the
  // key, so the RFC 9864 ESP384 label (-51) is not needed and is not accepted.
  'ec:secp384r1': Object.freeze({ name: 'ES384', coseAlgs: Object.freeze([-35]), signatureLength: 96, verifiable: true, nodeKeyType: 'ec', namedCurve: 'secp384r1', digest: 'sha384', dsaEncoding: 'ieee-p1363' } as const),
  'ec:secp521r1': Object.freeze({ name: 'ES512', coseAlgs: Object.freeze([-36]), signatureLength: 132, verifiable: false, nodeKeyType: 'ec', namedCurve: 'secp521r1', digest: null, dsaEncoding: null } as const),
  'ec:secp256k1': Object.freeze({ name: 'ES256K', coseAlgs: Object.freeze([-47]), signatureLength: 64, verifiable: false, nodeKeyType: 'ec', namedCurve: 'secp256k1', digest: null, dsaEncoding: null } as const),
  // ML-DSA (FIPS 204), pure, empty context, COSE labels from
  // draft-ietf-cose-dilithium. The signature is over the Sig_structure itself,
  // as with Ed25519, so the dispatch is the same `verify(null, ...)`.
  'ml-dsa-44': Object.freeze({ name: 'ML-DSA-44', coseAlgs: Object.freeze([-48]), signatureLength: 2420, verifiable: true, nodeKeyType: 'ml-dsa-44', namedCurve: null, digest: null, dsaEncoding: null } as const),
  'ml-dsa-65': Object.freeze({ name: 'ML-DSA-65', coseAlgs: Object.freeze([-49]), signatureLength: 3309, verifiable: true, nodeKeyType: 'ml-dsa-65', namedCurve: null, digest: null, dsaEncoding: null } as const),
  'ml-dsa-87': Object.freeze({ name: 'ML-DSA-87', coseAlgs: Object.freeze([-50]), signatureLength: 4627, verifiable: true, nodeKeyType: 'ml-dsa-87', namedCurve: null, digest: null, dsaEncoding: null } as const),
};

/**
 * Look up a table entry by its registry name (`Ed25519`, `ES256`, ...).
 *
 * Exists for the one question `resolveKeyAlgorithm` cannot answer: on a host
 * that refuses to LOAD a key of some algorithm, there is no key object to
 * resolve, yet that is exactly when a caller most needs to ask whether the
 * algorithm is computable here. Pair with `runtimeCanCompute`.
 */
export function algorithmByName(name: string): KeyAlgorithm | null {
  for (const alg of Object.values(KEY_ALGORITHMS)) {
    if (alg.name === name) return alg;
  }
  return null;
}

/**
 * SPKI DER prefix for an Ed25519 public key: SEQUENCE(44) { SEQUENCE(5) {
 * OID 1.3.101.112 } BIT STRING(33) }. RFC 8410 fixes the whole structure, so an
 * Ed25519 SPKI is always these 12 bytes followed by the 32-byte key.
 */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_SPKI_LENGTH = 44;

/**
 * Whether these bytes DECLARE themselves an Ed25519 public key, judged without
 * asking node:crypto to load them.
 *
 * Needed because a host that refuses EdDSA refuses at KEY LOAD, not only at
 * verify: with the OpenSSL FIPS provider active, `createPublicKey` throws
 * "Failed to read asymmetric key" and there is no key object left to resolve an
 * algorithm from. Reading the OID separates "this is an Ed25519 key my runtime
 * will not touch" from "these are garbage bytes", which is the difference
 * between an environment problem and tamper. Structure only: it says nothing
 * about whether the key is valid, trusted, or the right one.
 *
 * Byte-identical to the Python verifier's `looks_like_ed25519_key`, so the two
 * implementations classify the same bytes the same way.
 */
export function looksLikeEd25519Key(spkiDer: Uint8Array): boolean {
  if (spkiDer.length !== ED25519_SPKI_LENGTH) return false;
  return Buffer.from(spkiDer).subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX);
}

/**
 * SPKI DER prefix and total length for each ML-DSA parameter set: SEQUENCE {
 * SEQUENCE { OID 2.16.840.1.101.3.4.3.17/18/19 } BIT STRING { key } }, with
 * no parameters, so every key of a set is these bytes followed by its raw key.
 */
const ML_DSA_SPKI: ReadonlyArray<{ table: string; prefix: Buffer; length: number }> = [
  { table: 'ml-dsa-44', prefix: Buffer.from('30820532300b06096086480165030403110382052100', 'hex'), length: 1334 },
  { table: 'ml-dsa-65', prefix: Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'), length: 1974 },
  { table: 'ml-dsa-87', prefix: Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex'), length: 2614 },
];

/**
 * The table entry these bytes DECLARE by their SPKI structure, without asking
 * node:crypto to load them: Ed25519 or an ML-DSA parameter set, else null.
 * Same purpose as `looksLikeEd25519Key`, widened to every algorithm a host
 * can refuse at load: a Node.js build without ML-DSA cannot load an ML-DSA
 * key, and that must read as "not verified here", not as tamper.
 */
export function declaredKeyAlgorithm(spkiDer: Uint8Array): KeyAlgorithm | null {
  if (looksLikeEd25519Key(spkiDer)) return KEY_ALGORITHMS['ed25519'] ?? null;
  const bytes = Buffer.from(spkiDer);
  for (const { table, prefix, length } of ML_DSA_SPKI) {
    if (bytes.length === length && bytes.subarray(0, prefix.length).equals(prefix)) return KEY_ALGORITHMS[table] ?? null;
  }
  return null;
}

/** AlgorithmIdentifier contents (OID, then the curve OID for EC) for each table entry, hex. */
const SPKI_ALGORITHM_IDS: ReadonlyArray<{ table: string; id: string }> = [
  { table: 'ed25519', id: '06032b6570' },
  { table: 'ec:prime256v1', id: '06072a8648ce3d020106082a8648ce3d030107' },
  { table: 'ec:secp384r1', id: '06072a8648ce3d020106052b81040022' },
  { table: 'ml-dsa-44', id: '0609608648016503040311' },
  { table: 'ml-dsa-65', id: '0609608648016503040312' },
  { table: 'ml-dsa-87', id: '0609608648016503040313' },
];

/** The header length and content length of the DER element at `at`, or null. */
function derElement(der: Uint8Array, at: number, tag: number): { start: number; end: number } | null {
  if (der[at] !== tag || at + 1 >= der.length) return null;
  const first = der[at + 1] ?? 0;
  let length = first;
  let start = at + 2;
  if (first >= 0x80) {
    const lengthBytes = first & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4) return null;
    length = 0;
    for (let i = 0; i < lengthBytes; i++) length = length * 256 + (der[start + i] ?? 0);
    start += lengthBytes;
  }
  const end = start + length;
  return end <= der.length ? { start, end } : null;
}

/**
 * The table key the SPKI AlgorithmIdentifier of these bytes names (its OID,
 * and its curve for EC), read without node:crypto; null for any other
 * algorithm or for bytes that are not an SPKI. What the key IS, so that what
 * the host made of it can be checked against it.
 */
function spkiAlgorithmTableKey(der: Uint8Array): string | null {
  const outer = derElement(der, 0, 0x30);
  if (outer === null) return null;
  const algorithmId = derElement(der, outer.start, 0x30);
  if (algorithmId === null) return null;
  const id = Buffer.from(der.subarray(algorithmId.start, algorithmId.end)).toString('hex');
  return SPKI_ALGORITHM_IDS.find((entry) => entry.id === id)?.table ?? null;
}

/**
 * The narrow case where a key that would not LOAD must not read as tamper: the
 * bytes declare Ed25519 or ML-DSA by OID and this host cannot compute it.
 *
 * Judged from the OID rather than from capability alone, so genuinely tampered
 * key material still reads as tamper on every host, and both verifiers agree on
 * garbage bytes. On a host that CAN compute Ed25519 this is always false, so an
 * unloadable key there stays a signature failure exactly as before.
 */
function runtimeRefusedKey(publicKeyBase64: string): KeyAlgorithm | null {
  const declared = declaredKeyAlgorithm(Buffer.from(publicKeyBase64, 'base64'));
  return declared !== null && !hostComputes(declared) ? declared : null;
}

/** Small memo: a registry holds a handful of keys but chains hold millions of entries. */
const KEY_ALG_CACHE = new Map<string, KeyAlgorithm | 'unparseable' | 'unrecognized'>();
const KEY_ALG_CACHE_MAX = 256;

/**
 * Resolve the algorithm a base64 SPKI DER public key commits to. Returns:
 *
 * - a `KeyAlgorithm` when the key type is in the table (whether or not this
 *   build can verify it; `verifiable` says which);
 * - `'unrecognized'` for a well-formed key of a type the table does not carry
 *   (RSA, X25519, a curve with no COSE registration). Surfaces as
 *   CHAIN_UNSUPPORTED_ALGORITHM, never as a forgery;
 * - `'unparseable'` when the bytes are not a public key at all.
 */
export function resolveKeyAlgorithm(
  publicKeyBase64: string,
): KeyAlgorithm | 'unparseable' | 'unrecognized' {
  const resolved = resolveOnHost(publicKeyBase64);
  // Inside verifyAsIfHostComputed, a key this host refused to load resolves to
  // the algorithm its bytes declare (Ed25519 or ML-DSA, by structure). Never
  // cached: the cache holds only what the host itself answered.
  if (resolved === 'unparseable' && assumingHostRefusals()) return runtimeRefusedKey(publicKeyBase64) ?? resolved;
  return resolved;
}

/**
 * {@link resolveKeyAlgorithm}, with a key this host refused to LOAD read as
 * the algorithm its bytes declare (Ed25519 or ML-DSA, by structure, on a host
 * whose own known-answer test says it does not compute that algorithm). For a
 * site that judges a key before computing anything under it (a batched
 * entry's own key, a batch head's key, a history seal's key), so a host
 * refusal there reads as one, as it does for an entry's signature, and never
 * as a malformed key. Garbage bytes still resolve `'unparseable'`, and a key
 * of a type this build cannot compute still resolves `'unrecognized'`.
 */
export function resolveKeyAlgorithmOrHostRefused(publicKeyBase64: string): KeyAlgorithm | 'unparseable' | 'unrecognized' {
  const resolved = resolveKeyAlgorithm(publicKeyBase64);
  return resolved === 'unparseable' ? runtimeRefusedKey(publicKeyBase64) ?? resolved : resolved;
}

/** Whether `der` is exactly one DER element: a definite length that ends where the buffer does. */
function isOneDerElement(der: Uint8Array): boolean {
  if (der.length < 2) return false;
  const first = der[1] ?? 0;
  if (first < 0x80) return der.length === 2 + first;
  const lengthBytes = first & 0x7f;
  if (lengthBytes === 0 || lengthBytes > 4 || der.length < 2 + lengthBytes) return false;
  let length = 0;
  for (let i = 0; i < lengthBytes; i++) length = length * 256 + (der[2 + i] ?? 0);
  return der.length === 2 + lengthBytes + length;
}

function resolveOnHost(publicKeyBase64: string): KeyAlgorithm | 'unparseable' | 'unrecognized' {
  const cached = KEY_ALG_CACHE.get(publicKeyBase64);
  if (cached !== undefined) return cached;
  let resolved: KeyAlgorithm | 'unparseable' | 'unrecognized';
  try {
    const der = Buffer.from(publicKeyBase64, 'base64');
    // OpenSSL loads a key and ignores whatever follows it. Bytes after the
    // SPKI structure are not part of any key the Server published, so such
    // input is not a public key here.
    if (!isOneDerElement(der)) throw new TypeError('trailing bytes after the SPKI structure');
    const keyObj = createPublicKey({
      key: der,
      format: 'der',
      type: 'spki',
    });
    const type = keyObj.asymmetricKeyType;
    const tableKey =
      type === 'ec' ? `ec:${keyObj.asymmetricKeyDetails?.namedCurve ?? 'unknown'}` : (type ?? '');
    // A host can load a key without knowing its type: Node.js 24.5 loads an
    // ML-DSA key with `asymmetricKeyType` undefined, and computes nothing
    // under it. A key the host does not type as its own OID says is one the
    // host did not load, so it reads as the refused load does: the algorithm
    // its bytes declare, if this host cannot compute that, else not a key.
    const declared = spkiAlgorithmTableKey(der);
    if (declared !== null && declared !== tableKey) throw new TypeError('the host did not type this key as its SPKI algorithm');
    resolved = KEY_ALGORITHMS[tableKey] ?? 'unrecognized';
  } catch {
    resolved = 'unparseable';
  }
  if (KEY_ALG_CACHE.size >= KEY_ALG_CACHE_MAX) KEY_ALG_CACHE.clear();
  KEY_ALG_CACHE.set(publicKeyBase64, resolved);
  return resolved;
}



// --- Ed25519 verification (raw bytes) ---

/**
 * Verify an Ed25519 signature over raw bytes.
 * `publicKeyBase64` is the SPKI DER public key, base64-encoded
 * (the shape the Server's key registry publishes).
 *
 * Refuses non-Ed25519 keys. Node's `verify(null, ...)` silently falls back to
 * ECDSA/SHA-256 for EC keys, which would accept a signature no conformant
 * EdDSA verifier accepts (the Server guards the signing side the same way),
 * so the key type is asserted before any crypto runs.
 *
 * CAUTION for direct callers: as with `verifySignatureBytes`, `false` conflates
 * "did not verify" with "this host cannot compute EdDSA". Check
 * `runtimeCanCompute` first if that distinction matters to you.
 */
export function verifyEd25519Bytes(
  publicKeyBase64: string,
  input: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    if (!isOneDerElement(Buffer.from(publicKeyBase64, 'base64'))) return false;
    const publicKeyObj = createPublicKey({
      key: Buffer.from(publicKeyBase64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    if (publicKeyObj.asymmetricKeyType !== 'ed25519') return false;
    return verify(null, input, publicKeyObj, signature);
  } catch {
    return false;
  }
}

// --- Key-dispatched signature verification ---

/**
 * Perform the actual verify() call for a resolved algorithm, WITHOUT catching.
 *
 * Split out from `verifySignatureBytes` so that two different failures stay
 * distinguishable: a `false` return means the signature did not verify, while
 * a throw means the host runtime could not perform the operation at all (see
 * `runtimeCanCompute`). Collapsing those two into one boolean is what made a
 * FIPS-locked host report an intact Ed25519 chain as forged.
 *
 * ES256 and ES384 mirror how the Server verifies them: the SHA-256 or SHA-384
 * digest passed positionally, `dsaEncoding: 'ieee-p1363'` (COSE raw r||s, 64
 * or 96 bytes). The
 * Server normalizes to low-S at sign time but, like the Server's verifier,
 * high-S is accepted here: ECDSA malleability changes the envelope bytes,
 * which the hash-link layer already pins.
 */
function dispatchVerify(
  keyAlg: KeyAlgorithm,
  publicKeyBase64: string,
  input: Uint8Array,
  signature: Uint8Array,
): boolean {
  // Inside verifyAsIfHostComputed, a check this host refused (its known-answer
  // test already ran and failed) reads as verified. The known-answer test
  // itself never lands here: it runs only while the cache holds no answer.
  if (assumingHostRefusals() && keyAlg.verifiable && RUNTIME_SUPPORT_CACHE.get(keyAlg) === false) return true;
  if (!isOneDerElement(Buffer.from(publicKeyBase64, 'base64'))) return false;
  const keyObj = createPublicKey({
    key: Buffer.from(publicKeyBase64, 'base64'),
    format: 'der',
    type: 'spki',
  });
  // Redundant with resolution from the same bytes, kept so a refactor that
  // ever passes the algorithm in from elsewhere cannot reach Node's silent
  // key-type-dispatched fallback.
  if (keyObj.asymmetricKeyType !== keyAlg.nodeKeyType) return false;
  if (keyAlg.nodeKeyType === 'ec') {
    if (keyObj.asymmetricKeyDetails?.namedCurve !== keyAlg.namedCurve) return false;
    if (keyAlg.digest === null || keyAlg.dsaEncoding === null) return false;
    return verify(keyAlg.digest, input, { key: keyObj, dsaEncoding: keyAlg.dsaEncoding }, signature);
  }
  return verify(null, input, keyObj, signature);
}

// --- Runtime algorithm capability (known-answer tests) ---

/**
 * Fixed (key, message, signature) triples, one per `verifiable` algorithm,
 * generated once with this package's own dispatch and checked in.
 *
 * They exist to answer a question the algorithm table cannot: `verifiable`
 * says what this BUILD implements, which is only half of whether a signature
 * can be checked. The other half is whether the HOST RUNTIME will perform the
 * operation, and a runtime can refuse. An active OpenSSL FIPS provider
 * carries no EdDSA, so `verify()` throws
 * ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE for a perfectly good
 * Ed25519 key.
 *
 * Deliberately fixed, self-contained bytes rather than a freshly generated
 * keypair or anything read from the export under audit: promoting a signature
 * failure to "not checked" is a security-relevant downgrade, so the signal
 * that triggers it must be one no attacker can influence. Nothing in the
 * audited data reaches this test.
 */
const KAT_MESSAGE = Buffer.from('AGLedger verifier runtime known-answer test', 'utf8');

// Keyed on the frozen table entries themselves, not on `name`. A string-keyed
// map is one typo away from silently reverting this whole mechanism: a missing
// key reads as "no vector", the probe falls back to "supported", and every
// refusal goes back to reporting as a forged signature. There is no string to
// get wrong here, and the assertion below turns any remaining gap into a loud
// failure at import rather than a quiet downgrade at audit time.
const ALGORITHM_KATS = new Map<KeyAlgorithm, { spkiBase64: string; signatureBase64: string }>([
  [
    KEY_ALGORITHMS['ed25519'],
    {
      spkiBase64: 'MCowBQYDK2VwAyEAjChcTn8MOj5h5PpKz/+MvHfomativmvfmC1zV5Sczfo=',
      signatureBase64:
        'iinDVfJ5uwoE4aWjLhunX340+yPlu4l2S8RFG+IfXqzWoiIXYL/ND7+ouGVzAnejozCErkL9GneR1sc3vY1sAg==',
    },
  ],
  [
    KEY_ALGORITHMS['ec:prime256v1'],
    {
      spkiBase64:
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEyJ40hViXjp41rIWYdbJT9bUHWVjYWpsOLKdc4F1L+c4reEK7WmCx1fI4sl0okBN/lNvhZT+0HZ44aUw5HKmFA==',
      signatureBase64:
        'eQ8fKfXT5GuBUz7gueqcq9hTmzrJlSuaoF/ukCPtKJsxqrynVgIREn/XMPKbdSHp7wMyFOEAgmbVfoMDnR5x/Q==',
    },
  ],
  [
    KEY_ALGORITHMS['ec:secp384r1'],
    {
      spkiBase64:
        'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEnBY5YY4NaY21MROLzLa8e3jw6c5j1ebNFv29jDnB+aNAGuxk1dGLJptcDTnsgpw45lR2hCjiKUseIf95Tao2LR9SrdhFajS4kU67c8kjg/pes9LO69ot8cQIfu+yToni',
      signatureBase64:
        'UevJXyi6EMz+GTK52SSfBb1A+Z8e4rojB/8AYjR9WaVvwU65cd8ih1hBWA3NuGsCPFryTiHQ+o6GQT8hg7XbIBrK/24XJwR9QnPAlojJM2GdAIiTstx+xkKYOmA5TnVQ',
    },
  ],
  [KEY_ALGORITHMS['ml-dsa-44'], ML_DSA_44_KAT],
  [KEY_ALGORITHMS['ml-dsa-65'], ML_DSA_65_KAT],
  [KEY_ALGORITHMS['ml-dsa-87'], ML_DSA_87_KAT],
]);

// Every algorithm this build claims to compute must carry a vector proving the
// host can compute it. Failing at import is the point: a packaging slip here
// would otherwise surface as silently unverified audit chains.
for (const alg of Object.values(KEY_ALGORITHMS)) {
  if (alg.verifiable && !ALGORITHM_KATS.has(alg)) {
    throw new Error(
      `@agledger/verify-core packaging error: ${alg.name} is marked verifiable but carries no known-answer vector.`,
    );
  }
}

/** One probe per algorithm per process; the answer cannot change mid-run. */
const RUNTIME_SUPPORT_CACHE = new Map<KeyAlgorithm, boolean>();

/**
 * Whether the host runtime can actually compute `keyAlg`, proven by running
 * this build's own dispatch against a known-good signature.
 *
 * A throw and a `false` are treated identically: either way the runtime just
 * failed to confirm a signature known to be valid, so it cannot be trusted to
 * tell a good signature from a forged one. Fail closed, and callers must
 * surface this as "NOT verified, verify elsewhere", never as a pass and never
 * as tamper evidence.
 */
export function runtimeCanCompute(keyAlg: KeyAlgorithm): boolean {
  if (hostComputes(keyAlg)) return true;
  return assumingHostRefusals() && keyAlg.verifiable && ALGORITHM_KATS.has(keyAlg);
}

/** The lowest Node.js release this package verifies on: the first that computes ML-DSA, the Server's default signing algorithm. */
export const NODE_FLOOR = '24.6.0';

/** Present on a result, and returned by {@link runtimeBelowFloor}, only when the running Node.js is older than {@link NODE_FLOOR}. */
export interface RuntimeBelowFloor {
  belowFloor: true;
  /** The running Node.js, as `process.version` gives it. */
  nodeVersion: string;
  /** The lowest Node.js release verification runs on. */
  floor: string;
}

/**
 * Whether the running Node.js is older than {@link NODE_FLOOR}; null when it
 * is not. Node.js releases before the floor do not compute ML-DSA, so a
 * verdict reached there on a record a current Server signed is not one to
 * act on. The command-line verifiers stop here and reach no verdict; a
 * library caller reads this, or `runtime` on a result, and does the same.
 */
export function runtimeBelowFloor(): RuntimeBelowFloor | null {
  const parse = (v: string): number[] => v.replace(/^v/, '').split('.').map((n) => Number.parseInt(n, 10) || 0);
  const running = parse(process.version);
  const floor = parse(NODE_FLOOR);
  for (let i = 0; i < 3; i++) {
    const a = running[i] ?? 0;
    const b = floor[i] ?? 0;
    if (a > b) return null;
    if (a < b) return { belowFloor: true, nodeVersion: process.version, floor: NODE_FLOOR };
  }
  return null;
}

/** The sentence to show first when {@link runtimeBelowFloor} is not null. */
export function belowFloorNotice(runtime: RuntimeBelowFloor): string {
  return `This Node.js runtime (${runtime.nodeVersion}) does not compute ML-DSA, the Server's default signing algorithm: verification needs Node.js ${runtime.floor} or later. Run it again on Node.js ${runtime.floor} or later before acting on any result from this runtime.`;
}

/**
 * The host's own answer for `keyAlg`, from the known-answer test, whatever
 * {@link verifyAsIfHostComputed} assumes.
 */
function hostComputes(keyAlg: KeyAlgorithm): boolean {
  if (!keyAlg.verifiable) return false;
  const kat = ALGORITHM_KATS.get(keyAlg);
  // Unreachable for table entries (the import-time assertion above). A caller
  // that fabricated its own KeyAlgorithm lands here: fail closed, and do not
  // memoize, so a hostile or buggy consumer cannot poison the answer that
  // real verification depends on.
  if (!kat) return false;
  const cached = RUNTIME_SUPPORT_CACHE.get(keyAlg);
  if (cached !== undefined) return cached;
  let supported: boolean;
  try {
    supported = dispatchVerify(
      keyAlg,
      kat.spkiBase64,
      KAT_MESSAGE,
      Buffer.from(kat.signatureBase64, 'base64'),
    );
  } catch {
    supported = false;
  }
  RUNTIME_SUPPORT_CACHE.set(keyAlg, supported);
  return supported;
}

/**
 * Human-readable reason an algorithm could not be computed, for the detail
 * line of CHAIN_UNSUPPORTED_ALGORITHM. Distinguishes the two causes that share
 * that failure code, because they have different remedies: upgrade the
 * verifier, versus re-run somewhere the algorithm is permitted.
 */
export function describeUnsupportedAlgorithm(publicKeyBase64: string): string {
  const keyAlg = resolveKeyAlgorithm(publicKeyBase64);
  // Same reachability trap as `verifyCoseSign1`: on the host this sentence
  // exists for, the key never loaded, so there is no algorithm to resolve and
  // the generic "upgrade the verifier" text would send an auditor after a build
  // that is fine. Answer from the OID instead.
  const refused = typeof keyAlg !== 'object' ? runtimeRefusedKey(publicKeyBase64) : null;
  if (refused) return describeRuntimeRefusal(refused);
  if (typeof keyAlg !== 'object') {
    return 'commits to an algorithm this verifier build cannot compute. The chain is NOT verified; upgrade the verifier.';
  }
  if (!keyAlg.verifiable) {
    return `commits to ${keyAlg.name}, which this verifier build cannot compute. The chain is NOT verified; upgrade the verifier.`;
  }
  if (runtimeCanCompute(keyAlg)) {
    // No gap applies. Reached only by an external caller asking about a key
    // that verifies fine here, so say that rather than inventing a refusal:
    // this is exported API and its answer must not depend on the caller
    // having checked the precondition first.
    return `commits to ${keyAlg.name}, which this verifier build and this host can both compute. No algorithm gap applies to this key.`;
  }
  return describeRuntimeRefusal(keyAlg);
}

/** The host-refused-this-algorithm sentence, shared by both ways of reaching it. */
function describeRuntimeRefusal(keyAlg: KeyAlgorithm): string {
  return (
    `commits to ${keyAlg.name}, which this verifier build supports but this HOST RUNTIME refused to compute` +
    runtimeRefusalCause(keyAlg.name) +
    ' This is NOT tamper evidence: the signature was never checked, so the chain is neither verified nor refuted.' +
    ' Re-run the verification on a host without that restriction.'
  );
}

/** Why the host refused `name`, as the clause that ends the refusal sentence. */
/**
 * What a signature's bytes are under `keyAlg`, before anything is computed:
 * the all-zero sentinel of the algorithm's length, a length no signature
 * under it has, or a candidate signature. Read the same on every host, so a
 * site asks it before asking whether this host computes the algorithm.
 */
export function signatureShape(keyAlg: KeyAlgorithm, signature: Uint8Array): 'zero' | 'wrong-length' | 'signature' {
  if (signature.length !== keyAlg.signatureLength) return 'wrong-length';
  return signature.every((b) => b === 0) ? 'zero' : 'signature';
}

/**
 * Why this host refused to compute `name`, when that is known, as a clause:
 * an active OpenSSL FIPS provider for Ed25519 (it carries no EdDSA) or for
 * ML-DSA, or a Node.js runtime older than ML-DSA's for ML-DSA. Null when no
 * cause is known: the line then names the algorithm and claims no cause.
 */
export function hostRefusalCause(name: string): string | null {
  if (name === 'Ed25519') return isFipsActive() ? 'the OpenSSL FIPS provider is active, and it carries no EdDSA' : null;
  if (name.startsWith('ML-DSA-')) {
    return isFipsActive()
      ? 'the OpenSSL FIPS provider active on this host did not compute it'
      : `this Node.js runtime (${process.version}) does not compute it; Node.js computes ML-DSA from 24.6.0`;
  }
  return null;
}

function runtimeRefusalCause(name: string): string {
  // The FIPS clause names a missing EdDSA implementation, so it belongs only
  // to EdDSA. A FIPS provider carries ECDSA P-256 quite happily, and telling
  // an ES256 auditor that EdDSA is absent sends them somewhere useless.
  return isFipsActive() && name === 'Ed25519'
    ? ' because the OpenSSL FIPS provider is active, and it carries no EdDSA.'
    : name.startsWith('ML-DSA-')
      ? isFipsActive()
        ? ' because the OpenSSL FIPS provider active on this host did not compute it.'
        : ` because this Node.js runtime (${process.version}) does not compute it; Node.js computes ML-DSA from 24.6.0, so upgrade Node.js.`
      : '.';
}

/**
 * An algorithm a key commits to that could not be computed here, and why:
 * `host` when this verifier build supports it and the host runtime refused to
 * compute it (an active OpenSSL FIPS provider and Ed25519, or a Node.js build
 * without ML-DSA), `build` when this verifier build cannot compute it.
 * `algorithm` is null for a well-formed key of a type this build does not
 * recognize at all.
 */
export interface UncomputableAlgorithm {
  algorithm: string | null;
  cause: 'host' | 'build';
}

/**
 * The signature checks of a result that could not be computed, counted over
 * the whole artifact (each `CHAIN_UNSUPPORTED_ALGORITHM`, and each key
 * statement the walk could not check), and the algorithms of its keys this
 * host or build cannot compute. `count` 0 means every signature reached was
 * computed.
 */
export interface Uncomputable {
  count: number;
  algorithms: UncomputableAlgorithm[];
  /**
   * On an `unverifiable` result, every other failure code it lists (such as
   * KEY_CLOSURE_INVALID or CHAIN_SIGNING_KEY_UNANCHORED): each follows from
   * the checks this host could not compute, since with them verified nothing
   * fails. Empty on any other verdict.
   */
  consequences: string[];
  /**
   * On an `unverifiable` result, what the rerun behind it assumed verified.
   * `data`: a trust anchor this host computes was given, so every key was
   * trusted through signatures this host computed, and only signatures over
   * data that this host refused were assumed. `data-and-key-statements`: no
   * such anchor, so the key statements this host could not check were
   * assumed too, and the result is the same for an artifact and a forgery of
   * it; nothing about its keys was established here. Absent on any other
   * verdict.
   */
  assumed?: 'data' | 'data-and-key-statements';
  /**
   * With `assumed: 'data-and-key-statements'`, the algorithms of the trust
   * anchors given that name a key here; empty when none was given or none
   * names a key here.
   */
  anchorAlgorithms?: string[];
  /**
   * With `assumed: 'data-and-key-statements'`, true when trust anchors were
   * given and none names a key here, and the input would be valid without
   * them had the refused checks verified. A host that computes every
   * algorithm here reads the same input as `unanchored`. Absent otherwise.
   */
  pinUnmet?: true;
}

/**
 * The {@link UncomputableAlgorithm} of a key, given its SPKI DER base64, or
 * null when this build and this host can both compute it, or when the bytes
 * are not a public key at all (which is tamper class, not a gap).
 */
export function uncomputableAlgorithm(publicKeyBase64: string): UncomputableAlgorithm | null {
  const keyAlg = resolveOnHost(publicKeyBase64);
  if (typeof keyAlg !== 'object') {
    const refused = runtimeRefusedKey(publicKeyBase64);
    if (refused) return { algorithm: refused.name, cause: 'host' };
    return keyAlg === 'unrecognized' ? { algorithm: null, cause: 'build' } : null;
  }
  if (!keyAlg.verifiable) return { algorithm: keyAlg.name, cause: 'build' };
  return hostComputes(keyAlg) ? null : { algorithm: keyAlg.name, cause: 'host' };
}

/**
 * Set only for the duration of {@link verifyAsIfHostComputed}. Module state,
 * which is sound because every verifier in this package, and in
 * `@agledger/verify`, is synchronous: nothing else runs while it is set.
 */
let rerun: { statements: boolean } | null = null;

/**
 * Set while a key statement's signature is judged (see {@link judgingKeyStatements}).
 * Inside a rerun that does not assume key statements, the host's refusals are
 * not assumed there.
 */
let judgingStatements = false;

/** Whether a check this host refused counts as verified right here. */
function assumingHostRefusals(): boolean {
  return rerun !== null && (rerun.statements || !judgingStatements);
}

/**
 * Run `run` as though the signature checks this host refused under an
 * algorithm this build supports had verified, and return what it returns.
 * The counterfactual behind the `unverifiable` verdict (see
 * `unverifiableVerdict`): a result is unverifiable only when the same input,
 * re-verified this way, is valid.
 *
 * Only the host's refusals change. "Refused" is this build's own known-answer
 * test of the algorithm on this host, which nothing in an artifact can change,
 * so on a host that computes every algorithm this build supports, `run`
 * behaves exactly as it would outside. A key of a type this build cannot
 * compute still cannot be computed, a signature that was checked and did not
 * verify still does not, and hash, link and count checks run as they are.
 *
 * With `statements: false`, a refused check over a key statement (a vault
 * key's genesis, succession or closure, a federation key's history) is not
 * assumed: it reads exactly as it does outside, so no key reaches trust
 * through a signature this host did not compute. That is the rerun for a run
 * with a trust anchor this host can compute (see `hasComputableAnchor`).
 *
 * For verifiers built on this package. `run` must be synchronous; the
 * assumption is withdrawn when it returns or throws, and never outlives it. A
 * result read inside it is a counterfactual and must never be reported as a
 * verification.
 */
export function verifyAsIfHostComputed<T>(run: () => T, options: { statements: boolean } = { statements: true }): T {
  const outer = rerun;
  rerun = { statements: options.statements };
  try {
    return run();
  } finally {
    rerun = outer;
  }
}

/** Whether the caller is inside {@link verifyAsIfHostComputed}. */
export function isVerifyingAsIfHostComputed(): boolean {
  return rerun !== null;
}

/**
 * Whether this is a rerun that assumes only the refused signatures over data:
 * one under a trust anchor this host computes, where a key is trusted only
 * through signatures this host computed.
 */
export function isDataOnlyRerun(): boolean {
  return rerun !== null && !rerun.statements;
}

/**
 * Run `run`, which judges key statement signatures, so that a rerun that does
 * not assume key statements reads them as this host does. Every site that
 * decides key trust from a signature runs inside it.
 */
export function judgingKeyStatements<T>(run: () => T): T {
  const outer = judgingStatements;
  judgingStatements = true;
  try {
    return run();
  } finally {
    judgingStatements = outer;
  }
}

/** The keys among `publicKeys` (SPKI DER base64) whose digest is one of `anchors` (`sha256:<hex>` or bare hex). */
function anchoredAmong(anchors: readonly string[], publicKeys: Iterable<string>): string[] {
  const wanted = new Set(anchors.map((a) => a.toLowerCase().replace(/^sha256:/, '')));
  const out = new Set<string>();
  if (wanted.size === 0) return [];
  for (const spki of publicKeys) {
    if (wanted.has(hash('sha256', Buffer.from(spki, 'base64'), 'hex'))) out.add(spki);
  }
  return [...out];
}

/** The algorithm a key is, as this host reads it: a key it refused to load is the algorithm its bytes declare. */
function hostAlgorithmOf(spki: string): KeyAlgorithm | null {
  const keyAlg = resolveOnHost(spki);
  if (typeof keyAlg === 'object') return keyAlg;
  return keyAlg === 'unparseable' ? runtimeRefusedKey(spki) : null;
}

/**
 * Whether one of `anchors` is the digest of one of `publicKeys` (SPKI DER
 * base64) whose algorithm this host computes, by its own known-answer test.
 * With such an anchor this host can establish key trust itself, and the
 * counterfactual rerun assumes no key statement. Read from the host alone,
 * never from inside a rerun.
 */
export function hasComputableAnchor(anchors: readonly string[], publicKeys: Iterable<string>): boolean {
  return anchoredAmong(anchors, publicKeys).some((spki) => {
    const keyAlg = hostAlgorithmOf(spki);
    return keyAlg !== null && keyAlg.verifiable && hostComputes(keyAlg);
  });
}

/** The algorithms of the keys among `publicKeys` that `anchors` name, each once. */
export function anchorAlgorithms(anchors: readonly string[], publicKeys: Iterable<string>): string[] {
  return [...new Set(anchoredAmong(anchors, publicKeys).flatMap((spki) => {
    const keyAlg = hostAlgorithmOf(spki);
    return keyAlg === null ? [] : [keyAlg.name];
  }))];
}

/**
 * The algorithms among `publicKeys` (SPKI DER base64) this host or build
 * cannot compute, each once, in the order first met.
 */
export function uncomputableAlgorithms(publicKeys: Iterable<string>): UncomputableAlgorithm[] {
  const seen = new Map<string, UncomputableAlgorithm>();
  for (const spki of publicKeys) {
    const found = uncomputableAlgorithm(spki);
    if (found === null) continue;
    const id = `${found.cause}:${found.algorithm ?? ''}`;
    if (!seen.has(id)) seen.set(id, found);
  }
  return [...seen.values()];
}

/**
 * What to tell the holder of a result whose verdict is `unverifiable`: how
 * many signature checks could not be computed and under which algorithms,
 * that nothing was found wrong and the refused signatures were never
 * checked, that it is neither
 * evidence of tampering nor a pass, and the remedy for each cause. Built from
 * the same claims as the `CHAIN_UNSUPPORTED_ALGORITHM` detail lines. Show it
 * only where the verdict is `unverifiable`: it says nothing was found wrong,
 * which a `failed` result does not support.
 */
export function unverifiableDetail(
  uncomputable: Pick<Uncomputable, 'count' | 'algorithms'> & Partial<Pick<Uncomputable, 'consequences' | 'assumed' | 'anchorAlgorithms' | 'pinUnmet'>>,
): string {
  const { count, algorithms } = uncomputable;
  const name = (a: UncomputableAlgorithm): string => a.algorithm ?? 'an algorithm this build does not recognize';
  const host = algorithms.filter((a) => a.cause === 'host');
  const build = algorithms.filter((a) => a.cause === 'build');
  const where = host.length > 0 && build.length > 0
    ? 'on this host or by this verifier build'
    : build.length > 0 ? 'by this verifier build' : host.length > 0 ? 'on this host' : 'on this host or by this verifier build';
  const under = algorithms.length > 0 ? ` under ${listOf(algorithms.map(name))}` : '';
  const parts = [`${count} signature check${count === 1 ? '' : 's'}${under} could not be computed ${where}.`];
  for (const a of host) {
    parts.push(`This verifier build supports ${name(a)}, but this HOST RUNTIME refused to compute it${runtimeRefusalCause(name(a))}`);
  }
  if (build.length > 0) parts.push(`This verifier build cannot compute ${listOf(build.map(name))}.`);
  const { consequences = [] } = uncomputable;
  const refused = listOf(host.map(name)) || 'the algorithm';
  if (uncomputable.assumed === 'data-and-key-statements') {
    // No anchor this host computes: the keys here rest on key statements this
    // host could not check, so the result reads the same for a forgery.
    const anchors = uncomputable.anchorAlgorithms ?? [];
    parts.push(anchors.length > 0
      ? `The trust anchor given is ${listOf(anchors.map((a) => `an ${a} key`))}, which this host cannot use: the key statements that would link the keys here to it could not be checked, so no key was established on this host.`
      : uncomputable.pinUnmet === true
        ? 'The trust anchor given names no key in this input, so it anchored nothing, and no key was established on this host.'
        : 'No trust anchor this host can use was given, so no key was established on this host.');
    if (consequences.length > 0) {
      parts.push(`The other findings listed (${listOf(consequences)}) rest on key statements this host could not check.`);
    }
    parts.push('No signature here was verified under an established key: the record is neither verified nor refuted, and this is not a pass.');
    parts.push(
      `To verify it, pin the Server's current key of an algorithm this host computes (confirm it with the Server's operator), or re-run the verification on a host whose runtime computes ${refused}; the input is portable and the verification is offline.`,
    );
    if (build.length > 0) parts.push('Upgrade the verifier to a build that computes it, and verify again.');
    return parts.join(' ');
  }
  if (consequences.length > 0) {
    parts.push(
      `The other findings listed (${listOf(consequences)}) follow from those checks: with them verified, nothing fails. They are listed, and they are not evidence of tampering.`,
    );
  }
  const anchored = uncomputable.assumed === 'data' ? ' Every key a signature here was checked under was trusted through signatures this host computed; only signatures over data were left unchecked.' : '';
  parts.push(`Nothing was found wrong, and the signatures this host refused were never checked, so the chain is neither verified nor refuted.${anchored} This is NOT tamper evidence, and it is not a pass.`);
  if (host.length > 0) parts.push(`Re-run the verification on a host whose runtime computes ${refused}; the input is portable and the verification is offline.`);
  if (build.length > 0) parts.push('Upgrade the verifier to a build that computes it, and verify again.');
  if (algorithms.length === 0) parts.push('Re-run the verification on a host whose runtime computes the algorithm, or upgrade the verifier or Node.js.');
  return parts.join(' ');
}

/**
 * The line a `failed` result shows for the signature checks it could not
 * compute, beside the failure it names: how many, under which algorithms, and
 * that they were not checked here. Empty when there were none. A `failed`
 * result has a real failure, so this line never says nothing was found wrong.
 */
export function uncomputableNote(uncomputable: Pick<Uncomputable, 'count' | 'algorithms'>): string {
  const { count, algorithms } = uncomputable;
  if (count === 0) return '';
  const name = (a: UncomputableAlgorithm): string => a.algorithm ?? 'an algorithm this build does not recognize';
  const under = algorithms.length > 0 ? ` under ${listOf(algorithms.map(name))}` : '';
  const host = algorithms.some((a) => a.cause === 'host');
  const build = algorithms.some((a) => a.cause === 'build');
  const where = host && build ? 'on this host or by this verifier build' : build ? 'by this verifier build' : 'on this host';
  const mlDsa = !isFipsActive() && algorithms.some((a) => a.cause === 'host' && a.algorithm?.startsWith('ML-DSA-') === true);
  const upgrade = mlDsa
    ? ` This Node.js runtime (${process.version}) does not compute ML-DSA; Node.js computes it from 24.6.0, so upgrade Node.js and verify again.`
    : '';
  return `Beside that, ${count} signature check${count === 1 ? '' : 's'}${under} could not be computed ${where} (CHAIN_UNSUPPORTED_ALGORITHM): not checked here, so neither verified nor refuted.${upgrade}`;
}

function listOf(items: readonly string[]): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
}

/** Best-effort FIPS detection, used only to explain a failure, never to gate one. */
export function isFipsActive(): boolean {
  try {
    return getFips() === 1;
  } catch {
    return false;
  }
}

/**
 * Verify a raw signature under whatever algorithm the TRUSTED key commits to.
 * Generalizes `verifyEd25519Bytes`: the algorithm is resolved from the SPKI
 * key material, never from any header, and only `verifiable` table entries
 * dispatch; everything else returns false (fail closed; callers that need
 * the upgrade-vs-forgery distinction use `resolveKeyAlgorithm` first, as
 * `verifyCoseSign1` does).
 *
 * ES256 and ES384 mirror how the Server verifies them: the SHA-256 or SHA-384
 * digest passed positionally, `dsaEncoding: 'ieee-p1363'` (COSE raw r||s, 64
 * or 96 bytes). The
 * Server normalizes to low-S at sign time but, like the Server's verifier,
 * high-S is accepted here: ECDSA malleability changes the envelope bytes,
 * which the hash-link layer already pins.
 *
 * CAUTION for direct callers: `false` here means "did not verify" OR "this
 * host cannot compute the algorithm", which are opposite conclusions.
 * `verifyCoseSign1` gates on `runtimeCanCompute` before ever reaching this,
 * so it never conflates them; anything calling this primitive directly must
 * do the same check itself or risk reporting an intact signature as forged.
 */
export function verifySignatureBytes(
  publicKeyBase64: string,
  input: Uint8Array,
  signature: Uint8Array,
): boolean {
  const keyAlg = resolveKeyAlgorithm(publicKeyBase64);
  if (typeof keyAlg !== 'object' || !keyAlg.verifiable) return false;
  try {
    return dispatchVerify(keyAlg, publicKeyBase64, input, signature);
  } catch {
    return false;
  }
}

// --- COSE_Sign1 (RFC 9052 §4.4) verification ---

/** CBOR tag 18: tagged COSE_Sign1 envelope. */
const COSE_SIGN1_TAG = 18;
/** CBOR major type 6 (tag), value 18, short form: the required leading byte. */
const COSE_SIGN1_TAG_PREFIX = 0xd2;
const SIG_STRUCTURE_CONTEXT = 'Signature1';
/** COSE protected-header labels (RFC 9052 §3.1). */
const COSE_HEADER_ALG = 1;
const COSE_HEADER_KID = 4;

/**
 * Decode a tagged COSE_Sign1 envelope into its three load-bearing parts.
 * Returns null on any structural failure; the caller surfaces it as
 * CHAIN_COSE_DECODE_FAILED.
 */
export interface CoseSign1Parts {
  protectedBstr: Uint8Array;
  payloadBstr: Uint8Array;
  signature: Uint8Array;
}

export function decodeCoseSign1(bytes: Uint8Array): CoseSign1Parts | null {
  // Tag 18 is required (short-form 0xd2, matching the Server's encoder).
  // cborg's tag handler unwraps tag 18 but also returns an UNTAGGED 4-element
  // array verbatim, and the Server rejects untagged envelopes: producer and
  // offline verifier must agree on what a COSE_Sign1 is, so gate on the
  // leading byte the same way the Server's decoder does.
  if (bytes.length === 0 || bytes[0] !== COSE_SIGN1_TAG_PREFIX) return null;
  try {
    const decoded = cborDecode(bytes, {
      ...STRICT_CBOR_DECODE,
      useMaps: true,
      tags: { [COSE_SIGN1_TAG]: (control: () => unknown) => control() },
    }) as unknown;
    if (!Array.isArray(decoded) || decoded.length !== 4) return null;
    const [protectedBstr, , payloadBstr, signature] = decoded as [
      unknown,
      unknown,
      unknown,
      unknown,
    ];
    if (!(protectedBstr instanceof Uint8Array)) return null;
    if (!(payloadBstr instanceof Uint8Array)) return null;
    if (!(signature instanceof Uint8Array)) return null;
    return { protectedBstr, payloadBstr, signature };
  } catch {
    return null;
  }
}

/**
 * Verify a tagged COSE_Sign1 envelope's signature against the given public key.
 *
 * Reconstructs Sig_structure = ["Signature1", protected_bstr, h'' (empty
 * external_aad), payload_bstr] per RFC 9052 §4.4, deterministically CBOR-
 * encodes it (RFC 8949 §4.2.1), and verifies under the algorithm the trusted
 * key commits to. The producer used the exact same
 * construction, so byte-equality is required.
 *
 * Returns:
 *   - 'ok'           if the signature verifies
 *   - 'decode-fail'  if the envelope is malformed
 *   - 'invalid'      if the signature does not verify
 *   - 'unsigned'     if the signature slot is all-zero at the key's expected
 *                    signature length (a Server running without a signing key
 *                    at write time; chain integrity falls back to the hash-link
 *                    layer)
 *   - 'alg-mismatch' if the protected header's `alg` (label 1) is absent or is
 *                    not an algorithm the trusted key can produce. Tamper
 *                    class: one flipped header byte must read as forgery,
 *                    never as an upgrade notice
 *   - 'unsupported-key-algorithm' if the trusted key itself commits to an
 *                    algorithm this build cannot compute (and, when the alg is
 *                    recognized, the header agrees with it). Upgrade class,
 *                    but NEVER a pass: callers must fail closed
 *
 * Dispatch is bound to the TRUSTED key, not the header: at this point the
 * signature has not been checked, so the header `alg` is attacker-controlled
 * input. It is asserted equal to the key's expectation and never selects the
 * code path. The all-zero sentinel is checked only AFTER algorithm resolution,
 * at the key's expected signature length, so a zero-filled envelope of a
 * different algorithm's length is never misread as unsigned (or as forged).
 */
export type CoseVerifyOutcome =
  | 'ok'
  | 'decode-fail'
  | 'invalid'
  | 'unsigned'
  | 'alg-mismatch'
  | 'unsupported-key-algorithm';

export function verifyCoseSign1(
  coseSign1: Uint8Array,
  publicKeyBase64: string,
): CoseVerifyOutcome {
  const parts = decodeCoseSign1(coseSign1);
  if (!parts) return 'decode-fail';

  // A key that does not parse can verify nothing; preserve the historical
  // 'invalid' rather than misreporting garbage bytes as an algorithm gap.
  //
  // One exception, and it is deliberately narrow: bytes that DECLARE themselves
  // an Ed25519 or ML-DSA key (by structure) on a host that cannot compute it.
  // Such a runtime refuses the key at LOAD, so "did not parse" there means
  // "this host will not touch it", not "someone forged it", and the key is
  // read as the algorithm it declares.
  const keyAlg = resolveKeyAlgorithmOrHostRefused(publicKeyBase64);
  if (keyAlg === 'unparseable') return 'invalid';
  if (keyAlg === 'unrecognized') return 'unsupported-key-algorithm';

  const headerAlg = extractHeaderAlg(parts.protectedBstr);
  if (headerAlg === null || !keyAlg.coseAlgs.includes(headerAlg)) return 'alg-mismatch';
  // This build does not implement the algorithm: not verified, never "did not verify".
  if (!keyAlg.verifiable) return 'unsupported-key-algorithm';
  // Checks that need no computation run before the host's capability is
  // asked, so they read the same on every host: an all-zero signature of the
  // algorithm's length is the unsigned sentinel, and any other length cannot
  // be a signature under this key.
  const shape = signatureShape(keyAlg, parts.signature);
  if (shape === 'zero') return 'unsigned';
  if (shape === 'wrong-length') return 'invalid';
  // The host runtime refuses to compute it: not verified, never "did not verify".
  if (!runtimeCanCompute(keyAlg)) return 'unsupported-key-algorithm';

  const sigStructure: unknown[] = [
    SIG_STRUCTURE_CONTEXT,
    parts.protectedBstr,
    new Uint8Array(0),
    parts.payloadBstr,
  ];
  const toBeSigned = cborEncode(sigStructure, rfc8949EncodeOptions);
  return verifySignatureBytes(publicKeyBase64, toBeSigned, parts.signature) ? 'ok' : 'invalid';
}

/** Decode the protected header's `alg` (label 1); null when absent or not an int. */
export function extractHeaderAlg(protectedBstr: Uint8Array): number | null {
  try {
    const ph = cborDecode(protectedBstr, { ...STRICT_CBOR_DECODE, useMaps: true }) as Map<number, unknown>;
    const alg = ph.get(COSE_HEADER_ALG);
    if (typeof alg === 'number' && Number.isInteger(alg)) return alg;
    if (typeof alg === 'bigint') return Number(alg);
    return null;
  } catch {
    return null;
  }
}

/**
 * Extract the signature-covered `kid` (protected header label 4) as lowercase
 * hex, matching the key id shape the Server's key registry uses. Returns null
 * when absent or malformed. The caller cross-checks it against the row's
 * `signingKeyId` column: the column is a denormalized convenience, the kid is
 * signed, so a rewritten column surfaces as drift (Server mirror: signing_key_drift).
 */
export function extractKid(protectedBstr: Uint8Array): string | null {
  try {
    const ph = cborDecode(protectedBstr, { ...STRICT_CBOR_DECODE, useMaps: true }) as Map<number, unknown>;
    const kid = ph.get(COSE_HEADER_KID);
    if (!(kid instanceof Uint8Array)) return null;
    return Buffer.from(kid).toString('hex');
  } catch {
    return null;
  }
}

/**
 * Extract the chain-mechanics private claim (`-65537`) from a COSE_Sign1
 * protected header. Returns the decoded `{ position, previous_hash }` or null
 * if the claim is missing/malformed. The caller cross-checks it against the
 * row's `chainPosition` / `previousHash` columns; a divergence means the row
 * was renumbered after signing.
 */
export interface ChainClaim {
  position: number;
  previous_hash: string | null;
}

const AGLEDGER_LABEL_CHAIN = -65537;
const CHAIN_SUBLABEL_POSITION = 1;
const CHAIN_SUBLABEL_PREVIOUS_HASH = 2;

export function extractChainClaim(protectedBstr: Uint8Array): ChainClaim | null {
  try {
    const ph = cborDecode(protectedBstr, { ...STRICT_CBOR_DECODE, useMaps: true }) as Map<number, unknown>;
    const chain = ph.get(AGLEDGER_LABEL_CHAIN);
    if (!(chain instanceof Map)) return null;
    const position: unknown = chain.get(CHAIN_SUBLABEL_POSITION);
    const prev: unknown = chain.get(CHAIN_SUBLABEL_PREVIOUS_HASH);
    if (typeof position !== 'number' && typeof position !== 'bigint') return null;
    const positionNumber = typeof position === 'bigint' ? Number(position) : position;
    if (!Number.isInteger(positionNumber) || positionNumber < 1) return null;
    if (prev === null) return { position: positionNumber, previous_hash: null };
    if (!(prev instanceof Uint8Array)) return null;
    return { position: positionNumber, previous_hash: Buffer.from(prev).toString('hex') };
  } catch {
    return null;
  }
}

/**
 * Extract the actor identity claim (`-65539`) from a COSE_Sign1 protected
 * header. It is nested inside CWT_Claims (RFC 9597, label 15) rather than
 * sitting at the outer header level, because it IS an identity statement: the
 * Server keeps the outer level to IANA-known labels plus chain mechanics.
 *
 * `key_id` and `owner_id` are UUIDs the Server encodes as 16-byte CBOR byte
 * strings, returned here in canonical lowercase-hyphenated form so they
 * compare directly against the export's `actorId` / `actorOwnerId` columns.
 * Returns null when the claim is missing or malformed (Servers older than the
 * claim, or an envelope that will not decode) so the caller can skip rather
 * than fail an entry that never carried it.
 */
export interface ActorClaim {
  key_id: string;
  role: string;
  owner_id: string;
}

const COSE_HEADER_CWT_CLAIMS = 15;
const AGLEDGER_LABEL_ACTOR = -65539;
const ACTOR_SUBLABEL_KEY_ID = 1;
const ACTOR_SUBLABEL_ROLE = 2;
const ACTOR_SUBLABEL_OWNER_ID = 3;

/** 16 raw bytes to canonical lowercase-hyphenated UUID; null for any other length. */
function bytesToUuid(bytes: Uint8Array): string | null {
  if (bytes.length !== 16) return null;
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function extractActorClaim(protectedBstr: Uint8Array): ActorClaim | null {
  try {
    const ph = cborDecode(protectedBstr, { ...STRICT_CBOR_DECODE, useMaps: true }) as Map<number, unknown>;
    const cwt = ph.get(COSE_HEADER_CWT_CLAIMS);
    if (!(cwt instanceof Map)) return null;
    const actor: unknown = cwt.get(AGLEDGER_LABEL_ACTOR);
    if (!(actor instanceof Map)) return null;
    const keyIdBytes: unknown = actor.get(ACTOR_SUBLABEL_KEY_ID);
    const role: unknown = actor.get(ACTOR_SUBLABEL_ROLE);
    const ownerIdBytes: unknown = actor.get(ACTOR_SUBLABEL_OWNER_ID);
    if (!(keyIdBytes instanceof Uint8Array) || !(ownerIdBytes instanceof Uint8Array)) return null;
    if (typeof role !== 'string') return null;
    const keyId = bytesToUuid(keyIdBytes);
    const ownerId = bytesToUuid(ownerIdBytes);
    if (keyId === null || ownerId === null) return null;
    return { key_id: keyId, role, owner_id: ownerId };
  } catch {
    return null;
  }
}

// --- Optional envelope extensions (OIDC on-behalf-of, traceparent) ---

const TRACEPARENT_REGEX = /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;

/**
 * Extract the OIDC on-behalf-of context from a COSE_Sign1 payload bstr. The
 * payload IS the in-toto v1 Statement; `predicate.on_behalf_of` carries the RFC
 * 8693 claim set. Returns the decoded object or null if absent/malformed.
 */
export function extractOnBehalfOfClaim(
  payloadBstr: Uint8Array,
): Record<string, unknown> | null {
  try {
    const stmt = cborDecode(payloadBstr, { ...STRICT_CBOR_DECODE, useMaps: false }) as Record<string, unknown>;
    const predicate = stmt['predicate'];
    if (predicate === null || typeof predicate !== 'object' || Array.isArray(predicate)) {
      return null;
    }
    const block = (predicate as Record<string, unknown>)['on_behalf_of'];
    if (block === undefined || block === null) return null;
    if (typeof block !== 'object' || Array.isArray(block)) return null;
    return block as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Extract the W3C `traceparent` string from a COSE_Sign1 payload bstr. Reads
 * `predicate.traceparent` off the in-toto Statement; validates the v00 wire
 * shape and returns null for any non-conforming value so callers never see a
 * partially-trusted string.
 */
export function extractTraceparentClaim(payloadBstr: Uint8Array): string | null {
  try {
    const stmt = cborDecode(payloadBstr, { ...STRICT_CBOR_DECODE, useMaps: false }) as Record<string, unknown>;
    const predicate = stmt['predicate'];
    if (predicate === null || typeof predicate !== 'object' || Array.isArray(predicate)) {
      return null;
    }
    const tp = (predicate as Record<string, unknown>)['traceparent'];
    if (typeof tp !== 'string') return null;
    return TRACEPARENT_REGEX.test(tp) ? tp : null;
  } catch {
    return null;
  }
}

// --- Agent signature (predicate.on_behalf_of.agent_signature) ---

/**
 * Domain-separation prefix the Server applies before verifying an agent's
 * `X-Agent-Signature` at intake: the agent signs the UTF-8 bytes of this
 * prefix followed by the lowercase hex sha256 of the raw request body (the
 * hex string, not the digest bytes). Distinct from the cert proof-of-possession
 * prefix, so one signature cannot be replayed as the other.
 */
export const AGENT_SIGNATURE_CONTEXT = 'agledger.agent.sig.v1\n';

/**
 * An agent cert's public key in JWK form, as sent in `publicKeyJwk` at cert
 * exchange and signed into the cert's `EPHEMERAL_CERT_ISSUED` entry: an AKP
 * key (RFC 9964) for ML-DSA-87 or ML-DSA-65, a P-384 EC key, or the Ed25519
 * OKP key of a cert a Server before 4.0.0 issued.
 */
export type AgentPublicKeyJwk =
  | {
      kty: 'AKP';
      alg: 'ML-DSA-87' | 'ML-DSA-65';
      /** base64url of the raw public key. */
      pub: string;
    }
  | {
      kty: 'EC';
      crv: 'P-384';
      /** base64url of the 48-byte coordinates. */
      x: string;
      y: string;
    }
  | {
      kty: 'OKP';
      crv: 'Ed25519';
      /** base64url of the raw 32-byte public key. */
      x: string;
    };

/**
 * The agent-signature evidence the Server sealed into a chain entry, read from
 * the signed payload. Fields are left `unknown` where the verifier must check
 * their shape itself: a sealed value the Server never writes is a finding, not
 * something to coerce.
 */
export interface AgentSignatureClaim {
  /** `on_behalf_of.validated === true`: the Server vouched for the identity. */
  validated: boolean;
  /** `on_behalf_of.cert.id`, when a cert is sealed beside the signature. */
  certId: string | null;
  /** `on_behalf_of.cert.thumbprint`: `sha256:<hex>` RFC 7638 thumbprint of the cert's bound key. */
  certThumbprint: string | null;
  alg: unknown;
  signature: unknown;
  contentHash: unknown;
}

/**
 * Read `predicate.on_behalf_of.agent_signature` and the cert beside it from a
 * COSE_Sign1 payload bstr. Returns null when the entry carries no agent
 * signature.
 */
export function extractAgentSignatureClaim(payloadBstr: Uint8Array): AgentSignatureClaim | null {
  const obo = extractOnBehalfOfClaim(payloadBstr);
  if (obo === null) return null;
  const sig = obo['agent_signature'];
  if (sig === undefined || sig === null) return null;
  const sigObj =
    typeof sig === 'object' && !Array.isArray(sig) ? (sig as Record<string, unknown>) : {};
  const cert = obo['cert'];
  const certObj =
    cert !== null && typeof cert === 'object' && !Array.isArray(cert)
      ? (cert as Record<string, unknown>)
      : {};
  return {
    validated: obo['validated'] === true,
    certId: typeof certObj['id'] === 'string' ? certObj['id'] : null,
    certThumbprint: typeof certObj['thumbprint'] === 'string' ? certObj['thumbprint'] : null,
    alg: sigObj['alg'],
    signature: sigObj['signature'],
    contentHash: sigObj['content_hash'],
  };
}

const BASE64URL_32_BYTES = /^[A-Za-z0-9_-]{43}$/;

/**
 * RFC 7638 thumbprint of an Ed25519 JWK in the Server's `sha256:<hex>` form,
 * or null when the value is not an Ed25519 public-key JWK. The members are
 * hashed in the RFC's lexicographic order (`crv`, `kty`, `x`), which is what
 * the Server's thumbprint function produces for an OKP key.
 */
export function ed25519JwkThumbprint(jwk: unknown): string | null {
  if (jwk === null || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  const { kty, crv, x } = jwk as Record<string, unknown>;
  if (kty !== 'OKP' || crv !== 'Ed25519' || typeof x !== 'string' || !BASE64URL_32_BYTES.test(x)) {
    return null;
  }
  if (Buffer.from(x, 'base64url').length !== 32) return null;
  return `sha256:${sha256HexString(JSON.stringify({ crv, kty, x }))}`;
}

/** SPKI DER (base64) for an Ed25519 JWK, or null when it is not one. */
export function ed25519JwkToSpki(jwk: unknown): string | null {
  if (ed25519JwkThumbprint(jwk) === null) return null;
  const raw = Buffer.from((jwk as { x: string }).x, 'base64url');
  return Buffer.concat([ED25519_SPKI_PREFIX, raw]).toString('base64');
}

/** SPKI DER prefix of an uncompressed P-384 point: SEQUENCE { SEQUENCE { id-ecPublicKey, secp384r1 }, BIT STRING { 04 || x || y } }. */
const P384_SPKI_PREFIX = Buffer.from('3076301006072a8648ce3d020106052b8104002203620004', 'hex');
const P384_COORDINATE_BYTES = 48;

/** The bytes of a base64url member in its one spelling at `length` bytes, else null. */
function base64urlMember(value: unknown, length: number): Buffer | null {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}

/** An agent JWK read into the members its thumbprint hashes and its SPKI DER, or null. */
function readAgentJwk(jwk: unknown): { members: Record<string, string>; spki: Buffer } | null {
  if (jwk === null || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  const { kty, crv, alg, x, y, pub } = jwk as Record<string, unknown>;
  if (kty === 'OKP') {
    const spki = ed25519JwkToSpki(jwk);
    return spki === null ? null : { members: { crv: 'Ed25519', kty, x: x as string }, spki: Buffer.from(spki, 'base64') };
  }
  if (kty === 'AKP') {
    if (alg !== 'ML-DSA-87' && alg !== 'ML-DSA-65') return null;
    const set = ML_DSA_SPKI.find((entry) => entry.table === alg.toLowerCase());
    if (set === undefined) return null;
    const raw = base64urlMember(pub, set.length - set.prefix.length);
    return raw === null ? null : { members: { alg, kty, pub: pub as string }, spki: Buffer.concat([set.prefix, raw]) };
  }
  if (kty === 'EC') {
    if (crv !== 'P-384') return null;
    const xBytes = base64urlMember(x, P384_COORDINATE_BYTES);
    const yBytes = base64urlMember(y, P384_COORDINATE_BYTES);
    if (xBytes === null || yBytes === null) return null;
    return { members: { crv, kty, x: x as string, y: y as string }, spki: Buffer.concat([P384_SPKI_PREFIX, xBytes, yBytes]) };
  }
  return null;
}

/**
 * JWK thumbprint of an agent cert key in the Server's `sha256:<hex>` form, or
 * null when the value is not one (see {@link AgentPublicKeyJwk}). The members
 * hashed are the required ones in lexicographic order: `alg`, `kty`, `pub`
 * for an AKP key (RFC 9964), `crv`, `kty`, `x`, `y` for P-384 and `crv`,
 * `kty`, `x` for Ed25519 (RFC 7638). Other members (`use`, `kid`) are not
 * hashed.
 */
export function agentJwkThumbprint(jwk: unknown): string | null {
  const read = readAgentJwk(jwk);
  // Built in the order above; JSON.stringify keeps insertion order.
  return read === null ? null : `sha256:${sha256HexString(JSON.stringify(read.members))}`;
}

/** SPKI DER (base64) for an agent cert key, or null when the value is not one. */
export function agentJwkToSpki(jwk: unknown): string | null {
  return readAgentJwk(jwk)?.spki.toString('base64') ?? null;
}

export type AgentSignatureOutcome = 'ok' | 'invalid' | 'malformed' | 'unsupported';

const CONTENT_HASH_PATTERN = /^sha256:([0-9a-f]{64})$/;
const STANDARD_BASE64_64_BYTES = /^[A-Za-z0-9+/]{86}(==)?$/;

/** The `agent_signature.alg` label the Server seals for a cert key of each algorithm. */
const AGENT_SIGNATURE_ALG: Readonly<Record<string, string>> = {
  'ML-DSA-87': 'ML-DSA-87',
  'ML-DSA-65': 'ML-DSA-65',
  ES384: 'ES384',
  Ed25519: 'EdDSA',
};

/**
 * The algorithm an agent cert key signs with, or null when the key is not an
 * agent key. Read from the key's structure first, so an ML-DSA or Ed25519 key
 * reads as itself on a host that cannot load it.
 */
export function agentKeyAlgorithm(spkiBase64: string): KeyAlgorithm | null {
  const alg = declaredKeyAlgorithm(Buffer.from(spkiBase64, 'base64')) ?? resolveKeyAlgorithm(spkiBase64);
  return typeof alg === 'object' && alg.name in AGENT_SIGNATURE_ALG ? alg : null;
}

/**
 * Verify a sealed agent signature against the cert's key. The algorithm is
 * the key's own: ML-DSA-87 or ML-DSA-65 (pure, empty context), ES384 (the
 * 96-byte `r||s`, either S half), or Ed25519 on an entry sealed before
 * Server 4.0.0.
 *
 * - `ok`: the signature verifies over `AGENT_SIGNATURE_CONTEXT + <hex>`.
 * - `invalid`: well formed, and does not verify under this key, or the sealed
 *   `alg` names another algorithm than the key's.
 * - `malformed`: a shape the Server never writes (an `alg` it does not seal,
 *   a content hash not `sha256:<hex64>`, a signature that is not standard
 *   base64 at the algorithm's length). Nothing can verify it, which the Server
 *   also treats as a break.
 * - `unsupported`: this host cannot compute the key's algorithm. NOT verified
 *   and NOT tamper evidence.
 *
 * What it proves: the holder of the cert's private key signed that content
 * hash. It does not re-hash a request body; the export carries the hash, not
 * the body.
 */
export function verifyAgentSignature(
  spkiBase64: string,
  claim: Pick<AgentSignatureClaim, 'alg' | 'signature' | 'contentHash'>,
): AgentSignatureOutcome {
  if (typeof claim.alg !== 'string' || !Object.values(AGENT_SIGNATURE_ALG).includes(claim.alg)) return 'malformed';
  if (typeof claim.contentHash !== 'string') return 'malformed';
  const hashMatch = CONTENT_HASH_PATTERN.exec(claim.contentHash);
  if (!hashMatch) return 'malformed';
  const keyAlg = agentKeyAlgorithm(spkiBase64);
  if (keyAlg === null) return 'malformed';
  // The label is checked against the key, never used to choose the algorithm.
  if (AGENT_SIGNATURE_ALG[keyAlg.name] !== claim.alg) return 'invalid';
  if (typeof claim.signature !== 'string') return 'malformed';
  const sigBytes = Buffer.from(claim.signature, 'base64');
  if (sigBytes.length !== keyAlg.signatureLength) return 'malformed';
  // Ed25519 signatures were sealed with or without padding; the rest are padded.
  const spelled = keyAlg.name === 'Ed25519'
    ? STANDARD_BASE64_64_BYTES.test(claim.signature)
    : sigBytes.toString('base64') === claim.signature;
  if (!spelled) return 'malformed';
  // An all-zero signature verifies under no key, on any host.
  if (signatureShape(keyAlg, sigBytes) === 'zero') return 'invalid';
  if (!runtimeCanCompute(keyAlg)) return 'unsupported';
  const input = Buffer.from(`${AGENT_SIGNATURE_CONTEXT}${hashMatch[1]}`, 'utf8');
  return verifySignatureBytes(spkiBase64, input, sigBytes) ? 'ok' : 'invalid';
}

// --- in-toto v1 predicate extraction + binding-integrity projection ---

/**
 * Decode the predicate object from a COSE_Sign1 payload bstr. The payload IS
 * the in-toto v1 Statement; the predicate body lives at `payload.predicate`.
 * Returns null on any decode failure. Used by the binding-integrity check; the
 * entry's readable `payload` is a convenience view projected from this
 * predicate at write time; if the view was altered after signing,
 * `buildPredicateForRow(...) !== decodePredicate(...)`.
 */
export function decodePredicate(payloadBstr: Uint8Array): Record<string, unknown> | null {
  try {
    const stmt = cborDecode(payloadBstr, { ...STRICT_CBOR_DECODE, useMaps: false }) as Record<string, unknown>;
    const predicate = stmt['predicate'];
    if (predicate === null || typeof predicate !== 'object' || Array.isArray(predicate)) {
      return null;
    }
    return predicate as Record<string, unknown>;
  } catch {
    return null;
  }
}

const SCHEMA_EVENT_TYPES: ReadonlySet<string> = new Set([
  'SCHEMA_REGISTERED',
  'SCHEMA_IMPORTED',
  'SCHEMA_DIGEST_MISMATCH',
]);
const SCHEMA_EVENT_OUTCOMES: Record<string, string> = {
  SCHEMA_REGISTERED: 'REGISTERED',
  SCHEMA_IMPORTED: 'IMPORTED',
  SCHEMA_DIGEST_MISMATCH: 'DIGEST_MISMATCH',
};

const RECORD_STATE_RESERVED_KEYS: ReadonlySet<string> = new Set([
  'from',
  'to',
  'state_transition',
  'traces',
  'on_behalf_of',
  'traceparent',
]);

/**
 * Re-project (record_id, entry_type, payload) -> predicate body using the SAME
 * logic the Server uses at write time. This is the verifier-side mirror.
 *
 * Returns null when the row's payload is structurally insufficient (e.g.
 * SCHEMA_REGISTERED missing manifestDigest) or is not a JSON object at all (a
 * nulled or retyped column); the caller surfaces null as a binding mismatch
 * rather than throwing, so an attacker who zeros out payload can't crash the
 * verifier.
 */
export function buildPredicateForRow(
  recordId: string | null,
  entryType: string,
  payload: Record<string, unknown>,
): Record<string, unknown> | null {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return null;
  if (SCHEMA_EVENT_TYPES.has(entryType)) {
    return buildSchemaEventPredicateForRow(entryType, payload);
  }
  if (recordId === null) return null;
  return buildRecordStatePredicateForRow(recordId, entryType, payload);
}

function buildRecordStatePredicateForRow(
  recordId: string,
  entryType: string,
  payload: Record<string, unknown>,
): Record<string, unknown> {
  const transition = extractStateTransitionForRow(payload);

  const passthrough: Record<string, unknown> = {};
  for (const key of Object.keys(payload)) {
    if (RECORD_STATE_RESERVED_KEYS.has(key)) continue;
    passthrough[key] = payload[key];
  }

  const predicate: Record<string, unknown> = {
    record_id: recordId,
    entry_type: entryType,
  };
  if (transition !== undefined) predicate['state_transition'] = transition;
  if (Object.keys(passthrough).length > 0) predicate['payload'] = passthrough;

  const traces = payload['traces'];
  if (traces && typeof traces === 'object' && !Array.isArray(traces)) {
    predicate['traces'] = traces;
  }
  return predicate;
}

function extractStateTransitionForRow(
  payload: Record<string, unknown>,
): { from: string | null; to: string } | undefined {
  const explicit = payload['state_transition'];
  if (explicit && typeof explicit === 'object' && !Array.isArray(explicit)) {
    const t = explicit as { from?: unknown; to?: unknown };
    if (typeof t.to === 'string') {
      return { from: typeof t.from === 'string' ? t.from : null, to: t.to };
    }
  }
  const from = payload['from'];
  const to = payload['to'];
  if (typeof to === 'string') {
    return { from: typeof from === 'string' ? from : null, to };
  }
  return undefined;
}

function buildSchemaEventPredicateForRow(
  entryType: string,
  payload: Record<string, unknown>,
): Record<string, unknown> | null {
  const orgId = payload['orgId'];
  const schemaType = payload['type'] ?? payload['schemaType'] ?? payload['schema_type'];
  const rawSchemaVersion =
    payload['version'] ?? payload['schemaVersion'] ?? payload['schema_version'];
  const schemaVersion =
    typeof rawSchemaVersion === 'number' && Number.isFinite(rawSchemaVersion)
      ? String(rawSchemaVersion)
      : rawSchemaVersion;
  const manifestDigest = payload['manifestDigest'] ?? payload['manifest_digest'];
  const source = payload['source'];

  if (typeof schemaType !== 'string') return null;
  if (typeof schemaVersion !== 'string') return null;
  if (typeof manifestDigest !== 'string') return null;
  const outcome = SCHEMA_EVENT_OUTCOMES[entryType];
  if (outcome === undefined) return null;

  const predicate: Record<string, unknown> = {
    org_id: typeof orgId === 'string' ? orgId : null,
    schema_type: schemaType,
    schema_version: schemaVersion,
    manifest_digest: manifestDigest,
    outcome,
  };
  if (typeof source === 'string') predicate['source'] = source;
  return predicate;
}

/**
 * Order-insensitive deep equality over plain JSON-shaped values. Used by the
 * binding-integrity check: the rebuilt and decoded predicates may serialize
 * keys in different order across writer/reader paths.
 */
export function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null) return false;
  if (typeof a !== typeof b) return false;
  if (typeof a !== 'object') return false;
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  if (Array.isArray(b)) return false;
  const ao = a as Record<string, unknown>;
  const bo = b as Record<string, unknown>;
  const aKeys = Object.keys(ao);
  const bKeys = Object.keys(bo);
  if (aKeys.length !== bKeys.length) return false;
  for (const k of aKeys) {
    if (!Object.prototype.hasOwnProperty.call(bo, k)) return false;
    if (!deepEqual(ao[k], bo[k])) return false;
  }
  return true;
}

/**
 * Strip envelope-level sibling fields (`on_behalf_of`, `traceparent`) from a
 * decoded predicate. They ride alongside per-kind predicate fields on the wire
 * but the Server's own predicate builder (and our `buildPredicateForRow`
 * mirror) exclude them from the rebuilt predicate. Stripping here makes the
 * two shapes deep-equalable; envelope-level integrity is covered by the
 * signature and the OIDC-actor cross-check.
 */
export function stripEnvelopeExtensions(
  predicate: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(predicate)) {
    if (k === 'on_behalf_of' || k === 'traceparent') continue;
    out[k] = predicate[k];
  }
  return out;
}

/**
 * Whether the envelope extensions a row's payload carries are the ones the
 * entry signed. When a writer puts `on_behalf_of` (an object) or
 * `traceparent` (a W3C v00 string; any other value is dropped) at the top
 * level of the row payload, the Server lifts it into `predicate.on_behalf_of`
 * / `predicate.traceparent`, so a row copy must equal the signed value. The
 * row copy is what a reader of an export or dump sees, and
 * {@link stripEnvelopeExtensions} takes both sides out of the predicate
 * comparison, so without this check a rewritten or added row copy would still
 * verify.
 *
 * Anything else under those keys is ignored, as the Server ignores it: it
 * lifts only an object `on_behalf_of` and a v00 `traceparent`, so a genuine
 * older row holding another shape signed nothing for it.
 *
 * `projected` says whether the payload is one the Server fills from the
 * signed predicate. An export entry's is: the Server writes every
 * `on_behalf_of` and v00 `traceparent` the entry signed into it, including an
 * `on_behalf_of` built from the request's authentication, so a signed one the
 * payload lacks was deleted after export. A vault row's payload never holds
 * them (the Server keeps them only inside the signed envelope), so on a dump
 * a row without them is not a mismatch, and the identity is held to the row's
 * actor columns by the OIDC-actor check instead.
 */
export function envelopeExtensionsMatch(
  rowPayload: Record<string, unknown>,
  signedPredicate: Record<string, unknown>,
  projected = false,
): boolean {
  const obo = rowPayload['on_behalf_of'];
  const rowObo = obo !== null && typeof obo === 'object' && !Array.isArray(obo) ? obo : undefined;
  const signedOboRaw = signedPredicate['on_behalf_of'];
  const signedObo =
    signedOboRaw !== null && typeof signedOboRaw === 'object' && !Array.isArray(signedOboRaw) ? signedOboRaw : undefined;
  if (rowObo !== undefined && !deepEqual(rowObo, signedPredicate['on_behalf_of'])) return false;
  if (projected && signedObo !== undefined && rowObo === undefined) return false;

  const tp = rowPayload['traceparent'];
  const rowTp = typeof tp === 'string' && TRACEPARENT_REGEX.test(tp) ? tp : undefined;
  const signedTpRaw = signedPredicate['traceparent'];
  const signedTp = typeof signedTpRaw === 'string' && TRACEPARENT_REGEX.test(signedTpRaw) ? signedTpRaw : undefined;
  if (rowTp !== undefined && rowTp !== signedPredicate['traceparent']) return false;
  if (projected && signedTp !== undefined && rowTp === undefined) return false;
  return true;
}

// --- RFC 9162 Merkle (SCITT Receipt verifiable data structure) ---

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

function sha256Bytes(input: Uint8Array): Uint8Array {
  return new Uint8Array(hash('sha256', input, 'buffer'));
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/** RFC 9162 §2.1.1 leaf hash: SHA-256(0x00 || d). */
export function rfc9162LeafHash(leafData: Uint8Array): Uint8Array {
  return sha256Bytes(concat(LEAF_PREFIX, leafData));
}

/** RFC 9162 §2.1.1 internal-node hash: SHA-256(0x01 || left || right). */
export function rfc9162NodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256Bytes(concat(NODE_PREFIX, left, right));
}

/**
 * Verify a RFC 9162 §2.1.3.2 inclusion proof. Mirrors the Server-side
 * implementation; reproduced here so the verifier stays Server-free. False
 * when `leafIndex` or `treeSize` is not a safe integer: the walk halves them,
 * and a fraction, NaN or an unsafe integer would walk some other tree.
 */
export function verifyRfc9162Inclusion(
  leafHashBytes: Uint8Array,
  leafIndex: number,
  treeSize: number,
  path: readonly Uint8Array[],
  expectedRoot: Uint8Array,
): boolean {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize)) return false;
  if (leafIndex < 0 || leafIndex >= treeSize) return false;
  if (treeSize === 1) return path.length === 0 && bytesEqual(leafHashBytes, expectedRoot);
  // Arithmetic halving rather than `>>>`, which would wrap a size past 2^32.
  const half = (n: number) => Math.floor(n / 2);
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leafHashBytes;
  let i = 0;
  for (; i < path.length; i += 1) {
    if (sn === 0) return false;
    const p = path[i];
    if (fn % 2 === 1 || fn === sn) {
      r = rfc9162NodeHash(p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      r = rfc9162NodeHash(r, p);
    }
    fn = half(fn);
    sn = half(sn);
    if (sn === 0) {
      i += 1;
      break;
    }
  }
  if (sn !== 0) return false;
  if (i !== path.length) return false;
  return bytesEqual(r, expectedRoot);
}

// --- SCITT Receipt verifiable-data-proof extraction (label 396, key -1) ---

const COSE_HEADER_VDP = 396;
const VDP_INCLUSION_PROOF_KEY = -1;

export interface ReceiptInclusionProof {
  treeSize: number;
  leafIndex: number;
  auditPath: Uint8Array[];
}

/**
 * Extract the RFC 9162 inclusion proof from a COSE_Sign1 Receipt's unprotected
 * header. Returns null when the structure is wrong or the label is absent.
 */
export function extractReceiptInclusionProof(
  receiptBytes: Uint8Array,
): ReceiptInclusionProof | null {
  try {
    const decoded = cborDecode(receiptBytes, {
      ...STRICT_CBOR_DECODE,
      useMaps: true,
      tags: { [COSE_SIGN1_TAG]: (control: () => unknown) => control() },
    }) as unknown;
    if (!Array.isArray(decoded) || decoded.length !== 4) return null;
    const [, unprotected] = decoded as [unknown, unknown];
    if (!(unprotected instanceof Map)) return null;
    const vdp: unknown = unprotected.get(COSE_HEADER_VDP);
    if (!(vdp instanceof Map)) return null;
    const proof: unknown = vdp.get(VDP_INCLUSION_PROOF_KEY);
    if (!Array.isArray(proof) || proof.length !== 3) return null;
    const [treeSizeRaw, leafIndexRaw, pathRaw] = proof as [unknown, unknown, unknown];
    const treeSize =
      typeof treeSizeRaw === 'bigint'
        ? Number(treeSizeRaw)
        : typeof treeSizeRaw === 'number'
          ? treeSizeRaw
          : NaN;
    const leafIndex =
      typeof leafIndexRaw === 'bigint'
        ? Number(leafIndexRaw)
        : typeof leafIndexRaw === 'number'
          ? leafIndexRaw
          : NaN;
    if (!Number.isInteger(treeSize) || !Number.isInteger(leafIndex)) return null;
    if (!Array.isArray(pathRaw)) return null;
    const auditPath: Uint8Array[] = [];
    for (const seg of pathRaw) {
      if (!(seg instanceof Uint8Array)) return null;
      auditPath.push(seg);
    }
    return { treeSize, leafIndex, auditPath };
  } catch {
    return null;
  }
}

/**
 * Full end-to-end Receipt verification: decode envelope, verify TS signature
 * against `tsPublicKey`, extract VDP, recompute the Merkle root from
 * `signedStatementBytes`, assert it matches the COSE payload (the signed root).
 *
 * Returns:
 *   - 'ok':                TS sig valid AND reconstructed root matches
 *   - 'decode-fail':       envelope or VDP malformed
 *   - 'signature-invalid': TS signature fails (root cannot be trusted)
 *   - 'root-mismatch':     reconstructed root != COSE payload (proof lies about
 *                           which tree the leaf belongs to)
 *   - 'unsupported-algorithm': the TS key commits to an algorithm this build
 *                           cannot compute. Fail closed: the Receipt may be
 *                           genuine, but it is NOT verified
 */
export type ReceiptVerifyOutcome =
  | 'ok'
  | 'decode-fail'
  | 'signature-invalid'
  | 'root-mismatch'
  | 'unsupported-algorithm';

export function verifyReceipt(
  receiptBytes: Uint8Array,
  signedStatementBytes: Uint8Array,
  tsPublicKeyBase64: string,
): ReceiptVerifyOutcome {
  const parts = decodeCoseSign1(receiptBytes);
  if (!parts) return 'decode-fail';
  const sigOk = verifyCoseSign1(receiptBytes, tsPublicKeyBase64);
  if (sigOk === 'unsupported-key-algorithm') return 'unsupported-algorithm';
  if (sigOk !== 'ok') return 'signature-invalid';

  const vdp = extractReceiptInclusionProof(receiptBytes);
  if (!vdp) return 'decode-fail';
  // The Receipt payload IS the signed Merkle root the TS committed to.
  const signedRoot = parts.payloadBstr;
  const leaf = rfc9162LeafHash(signedStatementBytes);
  const ok = verifyRfc9162Inclusion(leaf, vdp.leafIndex, vdp.treeSize, vdp.auditPath, signedRoot);
  return ok ? 'ok' : 'root-mismatch';
}

// --- Merkle tree (org_admin_reads), RFC 9162 §2.1 over hex leaf hashes ---

/**
 * The org_admin_reads log is the same RFC 9162 §2.1 SHA-256 tree the Receipts
 * above use. Its rows store and serve each hash as lowercase hex, so these are
 * hex forms of the byte functions: every hex string is decoded to the 32 bytes
 * it denotes before hashing, never hashed as text.
 */

const HEX_32_BYTES = /^[0-9a-f]{64}$/;

function hexToBytes(hex: string): Uint8Array | null {
  return HEX_32_BYTES.test(hex) ? new Uint8Array(Buffer.from(hex, 'hex')) : null;
}

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

/**
 * A read-log leaf's `leaf_hash`: hex(SHA-256(0x00 || cose_sign1)), the RFC
 * 9162 leaf hash of the leaf's COSE_Sign1 bytes. It is also the next leaf
 * claim's signed `previous_hash`.
 */
export function orgReadLeafHash(coseSign1: Uint8Array): string {
  return bytesToHex(rfc9162LeafHash(coseSign1));
}

/** Largest power of two strictly below n (n >= 2), the RFC 9162 §2.1.1 split point. */
function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function rootOfLeafHashes(leafHashes: readonly Uint8Array[], lo: number, hi: number): Uint8Array {
  if (hi - lo === 1) return leafHashes[lo];
  const k = splitPoint(hi - lo);
  return rfc9162NodeHash(rootOfLeafHashes(leafHashes, lo, lo + k), rootOfLeafHashes(leafHashes, lo + k, hi));
}

/**
 * RFC 9162 §2.1.1 Merkle Tree Hash over leaf hashes already computed with
 * {@link orgReadLeafHash}, as hex. The empty tree is SHA-256(""). A leaf hash
 * that is not 64 lowercase hex characters cannot be a stored `leaf_hash`, so
 * the result is null rather than a root over bytes nobody wrote.
 */
export function orgReadMerkleRoot(leafHashesHex: readonly string[]): string | null {
  if (leafHashesHex.length === 0) return sha256Hex(new Uint8Array(0));
  const leaves: Uint8Array[] = [];
  for (const h of leafHashesHex) {
    const b = hexToBytes(h);
    if (b === null) return null;
    leaves.push(b);
  }
  return bytesToHex(rootOfLeafHashes(leaves, 0, leaves.length));
}

/**
 * Verify an org_admin_reads inclusion proof (`GET
 * /v1/audit/org-reads/checkpoints/{id}/proof`): the RFC 9162 §2.1.3.2 audit
 * path walk over hex values. A one-leaf tree has an empty path. False on any
 * value that is not 64 lowercase hex characters, and on a `leafIndex` or
 * `treeSize` that is not a safe integer (a JSON number can be 0.5 or 1e300).
 */
export function verifyOrgReadInclusion(
  leafHashHex: string,
  leafIndex: number,
  treeSize: number,
  pathHex: readonly string[],
  expectedRootHex: string,
): boolean {
  const leaf = hexToBytes(leafHashHex);
  const root = hexToBytes(expectedRootHex);
  if (leaf === null || root === null) return false;
  const path: Uint8Array[] = [];
  for (const p of pathHex) {
    const b = hexToBytes(p);
    if (b === null) return false;
    path.push(b);
  }
  return verifyRfc9162Inclusion(leaf, leafIndex, treeSize, path, root);
}

/**
 * A run of chain positions in prose: `entry 4 was` for one position, `entries
 * 4 through 9 were` for more. `verb` is the plural form (`were`, `are`).
 */
export function entryRun(from: number, through: number, verb: 'were' | 'are'): string {
  if (from === through) return `entry ${from} ${verb === 'were' ? 'was' : 'is'}`;
  return `entries ${from} through ${through} ${verb}`;
}
