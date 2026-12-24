/**
 * The shared per-chain verification walk.
 *
 * This is the single body of logic the SDK /verify, CLI, MCP server, and
 * @agledger/verify all run, replacing four hand-vendored copies. It walks ONE
 * hash chain (a single record's lifecycle, or a single per-org schema-event
 * chain) over a normalized entry shape and emits the canonical failure
 * taxonomy.
 *
 * Two input surfaces feed it through thin adapters:
 *   - the live `/audit-export` JSON (per-record; see audit-export.ts)
 *   - the offline NDJSON vault dump (full-vault; @agledger/verify)
 *
 * Checks split into two tiers:
 *   - ALWAYS-RUN (every surface): position monotonicity, payloadHash =
 *     sha256(cose_sign1), previous-hash link, COSE_Sign1 decode, the signed
 *     protected-header chain-claim cross-check, and the Ed25519 signature.
 *   - INPUT-GATED (only when the normalized entry, or the caller, supplies the
 *     inputs): binding-integrity, OIDC-actor cross-check, temporal
 *     key-validity, the agent-signature re-check, and key anchoring (a
 *     registry marked by `applyKeyTrust`). The first three run on
 *     the dump and on any export from a Server that ships the row fields
 *     (>= v0.26.x). The agent-signature check needs the cert's public key,
 *     which neither surface carries, so it runs only when the caller passes
 *     `agentKeys`. A check without its input is reported `skipped_no_input`,
 *     NEVER folded into a green verdict.
 *
 * Failure ordering is fixed so `brokenAt` is deterministic. The null-key
 * branch comes LAST, after the binding/OIDC checks, so a row written without a
 * signing key is still subject to every structural check, and a tamper finding
 * on it is reported under its own code rather than as CHAIN_ENTRY_UNSIGNED.
 * That branch grades the entry the way the Server does: an unsigned entry
 * after a signed one in its chain, or written at or after the earliest key
 * activation (`signingSince`), is CHAIN_ENTRY_UNSIGNED; an earlier one is a
 * `skipped` signature, reduced coverage rather than a break.
 */
import {
  hostRefusalCause,
  buildPredicateForRow,
  decodeCoseSign1,
  decodePredicate,
  deepEqual,
  describeUnsupportedAlgorithm,
  resolveKeyAlgorithmOrHostRefused,
  agentJwkThumbprint,
  agentJwkToSpki,
  agentKeyAlgorithm,
  extractAgentSignatureClaim,
  extractActorClaim,
  extractChainClaim,
  extractHeaderAlg,
  extractKid,
  extractOnBehalfOfClaim,
  resolveKeyAlgorithm,
  sha256Hex,
  stripEnvelopeExtensions,
  envelopeExtensionsMatch,
  verifyAgentSignature,
  verifyCoseSign1,
  type AgentPublicKeyJwk,
} from './primitives.js';
import { canonicalizeJson, checkFederationWire, extractFederationWire, type FederationKeyRegistry } from './federation-wire.js';
import { createHash } from 'node:crypto';
import { checkBatchProof, isBatchedProtectedHeader, type BatchHeadRegistry, type BatchProofInput } from './batch.js';
import { resolveHistorySealLeaf, type HistorySealLeaf, type HistorySealPlan, type HistorySealProofInput } from './history-seal.js';
import type { FailureCode } from './failures.js';
import { instantMs, rfc3339Ms } from './instant.js';
import { assertKnownOptions } from './options.js';

/**
 * Where a verification key came from. `supplied`: the caller passed it (from
 * `GET /v1/verification-keys`, `/.well-known/scitt-keys`, its own records).
 * `embedded`: the artifact under verification shipped it. Neither says the key
 * is trusted: a key the Server serves comes from its database, which is what
 * a key-registry attacker writes to. Trust comes from walking the signed key
 * statements from a pinned anchor (`trustAnchors`, see `computeKeyTrust`),
 * reported per key as `trust`.
 */
export type KeySource = 'supplied' | 'embedded';

/**
 * What the key-statement walk concluded about a key (see `applyKeyTrust`).
 * `anchored`: signed statements link it to a pinned anchor. `unanchored`:
 * nothing signed does, so entries under it fail CHAIN_SIGNING_KEY_UNANCHORED.
 * `undecided`: the only link runs through a signature this host cannot
 * compute, so entries under it are CHAIN_UNSUPPORTED_ALGORITHM, not tamper.
 */
export type KeyTrustState = 'anchored' | 'unanchored' | 'undecided';

/** A public key the walk can verify signatures against. */
export interface VerificationKey {
  keyId: string;
  /** SPKI DER, base64-encoded (the shape the Server's key registry publishes). */
  spkiBase64: string;
  /**
   * `supplied` = passed by the caller. `embedded` = shipped inside the
   * artifact being verified (the export or dump the Server produced). Surfaced
   * in the result so a caller can tell whether it verified against a key it
   * brought or against the artifact's own answer key.
   */
  source: KeySource;
  /**
   * Algorithm the key registry DECLARES for this key (the Server's
   * registry algorithm field), when the input surface carries it.
   * Cross-checked against the algorithm the SPKI key material actually commits
   * to: a divergence means the registry row lies about its own key and fails
   * CHAIN_ALG_MISMATCH. The declared string never selects the verification
   * code path; only the key material does.
   */
  algorithm?: string;
  /** Optional temporal-validity window. */
  activatedAt?: string;
  retiredAt?: string | null;
  /**
   * The instant from which `distrustedKeys` (`VAULT_DISTRUSTED_KEYS` on the
   * Server) voids what this key signs, set by `applyKeyTrust` when it ends the
   * window before `retiredAt`. Entries written after it fail CHAIN_KEY_EXPIRED
   * worded as past the distrust cutoff: the key was not retired there.
   */
  distrustCutoff?: string;
  /**
   * Set by `applyKeyTrust` on a walk over a dump, for a key `distrustedKeys`
   * names: the instant from which what it signs counts for nothing, and the
   * earliest retirement a key the walk trusts signed for it (see the
   * `DistrustSpan` of `computeKeyTrust`). An entry it signed outside its
   * trust (the key unanchored, or the entry written at or after the cutoff),
   * written before that retirement and whose signature verifies under it, is
   * accounted for: listed as CHAIN_SIGNED_BY_DISTRUSTED_KEY, never a failure.
   */
  distrustSpan?: { cutoff: string | null; retiredAt: string | null };
  /**
   * The key-statement walk's verdict on this key, set by `applyKeyTrust`.
   * Absent when no walk ran (no `trustAnchors`), and the result then reports
   * `optionalChecks.key_anchoring: skipped_no_input`; with a walk and no
   * entry reaching the check, `not_checked`.
   */
  trust?: KeyTrustState;
}

export type KeyRegistry = ReadonlyMap<string, VerificationKey>;

/**
 * Index keys by key id. A key whose `spkiBase64` is not a non-empty string
 * carries no key material (a registry row with its public key nulled), so it
 * is left out: an entry naming it fails CHAIN_SIGNATURE_MISSING_KEY.
 */
export function buildKeyRegistry(keys: readonly VerificationKey[]): KeyRegistry {
  const map = new Map<string, VerificationKey>();
  for (const k of keys) {
    if (typeof k.spkiBase64 !== 'string' || k.spkiBase64 === '') continue;
    map.set(k.keyId, k);
  }
  return map;
}

/**
 * Agent cert keys for the agent-signature check, indexed by the RFC 7638
 * thumbprint (`sha256:<hex>`) the Server seals as
 * `predicate.on_behalf_of.cert.thumbprint`. Values are SPKI DER, base64.
 */
export type AgentKeyRegistry = ReadonlyMap<string, string>;

/**
 * An agent cert key as an agent records it: the JWK under `publicKeyJwk`,
 * beside whatever else the record keeps (`certId`, `agentId`). Only the JWK is
 * read.
 */
export interface AgentKeyEntry {
  publicKeyJwk: AgentPublicKeyJwk;
  [field: string]: unknown;
}

const AGENT_JWK_SHAPES =
  'Expected { kty: "AKP", alg: "ML-DSA-87" | "ML-DSA-65", pub }, { kty: "EC", crv: "P-384", x, y }, or for a cert issued before Server 4.0.0 { kty: "OKP", crv: "Ed25519", x }, each member base64url.';

/**
 * Index caller-supplied agent cert keys by thumbprint. A key is matched to an
 * entry only through the thumbprint that entry signed, so a key supplied for
 * the wrong cert is never checked against it: it simply matches nothing.
 * That is also why the source of a key needs no trust: the signed thumbprint
 * is what binds it. Throws `TypeError` on anything that is not an agent cert
 * key JWK (see `AgentPublicKeyJwk`).
 */
export function buildAgentKeyRegistry(jwks: ReadonlyArray<AgentPublicKeyJwk | AgentKeyEntry>): AgentKeyRegistry {
  if (!Array.isArray(jwks)) {
    throw new TypeError(`agentKeys must be an array of agent cert key JWKs. ${AGENT_JWK_SHAPES}`);
  }
  const map = new Map<string, string>();
  jwks.forEach((given, i) => {
    // An entry of the keys file an agent keeps: the JWK under `publicKeyJwk`.
    const entry: unknown = given;
    const jwk = (typeof entry === 'object' && entry !== null && 'publicKeyJwk' in entry ? (entry as AgentKeyEntry).publicKeyJwk : entry) as AgentPublicKeyJwk;
    const thumbprint = agentJwkThumbprint(jwk);
    const spki = agentJwkToSpki(jwk);
    if (thumbprint === null || spki === null) {
      throw new TypeError(
        `agentKeys[${i}] is not an agent cert key JWK. ${AGENT_JWK_SHAPES} It is the publicKeyJwk sent at cert exchange (also the cnf.jwk claim inside the certJws), bare or as { publicKeyJwk: {...} }.`,
      );
    }
    map.set(thumbprint, spki);
  });
  return map;
}

/** One chain entry, plus the inputs the input-gated checks consume when the surface carries them. */
export interface NormalizedEntry {
  /** Identity for messages: recordId (export) or chainKey (dump). */
  scopeId: string;
  chainPosition: number;
  payloadHash: string;
  previousHash: string | null;
  /** Base64-encoded canonical COSE_Sign1 envelope. */
  coseSign1: string;
  signingKeyId: string | null;
  /**
   * ISO-8601 write time, for temporal key-validity and the unsigned-entry
   * rule. The Server writes one on every entry, so wherever the walk needs it
   * (the entry's key carries a window, or the entry is unsigned and the key
   * set dates the start of signing) a missing or unparseable value fails
   * CHAIN_MALFORMED_ENTRY rather than skipping the check.
   */
  createdAt?: string | null;
  /** Inputs for the binding-integrity check (dump path). */
  binding?: {
    recordId: string | null;
    entryType: string;
    payload: Record<string, unknown>;
    /**
     * True when `payload` is a projection that carries every envelope
     * extension the entry signed, as an export entry's does: the Server
     * writes `on_behalf_of` and `traceparent` into it from the signed
     * predicate. Then a signed extension missing from `payload` is a
     * mismatch. A vault row's payload never holds them, so the dump path
     * leaves this unset.
     */
    extensionsProjected?: boolean;
  };
  /**
   * Set on an entry that lacks the `binding` inputs where the walk needs them
   * (a sibling carries them, or the caller supplied federation keys), with
   * what is missing. The entry then fails CHAIN_PAYLOAD_BINDING_MISMATCH
   * rather than reading as an entry with nothing to check.
   */
  bindingRequired?: { detail: string; federationWire: boolean };
  /**
   * The read time this entry is judged against when it carries the batch
   * marker and no inclusion proof, as `batchPendingSince` is for the whole
   * walk: set on an entry of a page walk, from the read time of the page it
   * was served on. Present (a string or null), it takes the place of
   * `batchPendingSince` for this entry; null reads as nothing dating it.
   * Throws `TypeError` from `verifyChain` when it is a string that does not
   * parse.
   */
  batchPendingSince?: string | null;
  /** Inputs for the OIDC-actor cross-check (dump path). */
  oidcActor?: {
    iss: string | null;
    sub: string | null;
    synthesized: boolean | undefined;
  };
  /**
   * Inputs for the actor-attribution cross-check: the row columns a report
   * displays as "who did this". The export carries them as `actorId` /
   * `actorRole` / `actorOwnerId`, the dump as `actor_key_id` / `actor_role` /
   * `actor_owner_id`. Absent on older artifacts, which skips the check.
   */
  actorAttribution?: {
    actorId: string | null;
    actorRole: string | null;
    actorOwnerId: string | null;
  };
  /**
   * The evidence body an `?evidence=true` export inlines at the entry's
   * `evidence` (export path). Present on the entry, however it is spelled, →
   * the evidence-binding check runs: the body is an unsigned projection, and
   * its authority comes only from hashing to the hash the entry signs.
   */
  inlinedEvidence?: { value: unknown };
  /**
   * The inclusion proof the artifact carries for an entry written under the
   * batched signing cadence (an export's `integrity.batch`, a dump's
   * `vault_batch_leaves.ndjson` row). Read only on an entry whose protected
   * header carries the batch marker.
   */
  batch?: BatchProofInput | null;
  /**
   * The chain key a batch leaf names for this entry's chain: the record id on
   * a record chain, the schema chain's checkpoint key on a schema chain. When
   * absent, `scopeId` is used, which is right for a record export.
   */
  batchChainKey?: string;
}

/**
 * Checks that run only when their input is present. `agent_signature` is
 * applied when at least one entry carrying a Server-validated agent signature
 * had its cert key supplied by the caller (`agentKeys`); neither the export
 * nor the dump carries cert public keys.
 */
export type OptionalCheck =
  | 'payload_binding'
  | 'oidc_actor'
  | 'actor_attribution'
  | 'key_temporal'
  | 'agent_signature'
  | 'key_anchoring'
  | 'federation_wire'
  | 'evidence_binding'
  | 'history_seal';
/**
 * `applied`: the check ran. `skipped_no_input`: the input it needs is absent.
 * `not_checked`: the input was given but no entry reached the check, because
 * the chain broke before it or no entry was signed. Only `key_anchoring` has
 * a caller-level input and so can be `not_checked`.
 */
export type CheckApplicability = 'applied' | 'skipped_no_input' | 'not_checked';

export interface SignatureOutcome {
  /**
   * - `ok` / `invalid` / `decode-fail`: the signature was checked (and passed,
   *   failed, or the envelope would not decode).
   * - `unsigned`: kept for type compatibility; `verifyChain` does not
   *   produce it. An all-zero signature on an entry that names a key is
   *   `invalid` (CHAIN_SIGNATURE_INVALID), as the Server grades it.
   * - `skipped`: the chain is intact but this entry has no signing key, so the
   *   signature check was deliberately not run. Only an entry written before
   *   the install began signing gets here: before any signed entry in its
   *   chain and before the earliest key activation. Any other unsigned entry
   *   fails CHAIN_ENTRY_UNSIGNED.
   * - `not-checked`: a structural/chain check failed at or before this entry,
   *   so verification short-circuited before reaching the signature. Reads as a
   *   consequence of an upstream break, never as a benign skip.
   * - `unsupported`: the signature could not be computed at all, either
   *   because this build does not implement the algorithm or because the host
   *   runtime refused it (an active OpenSSL FIPS provider carries no EdDSA).
   *   CHAIN_UNSUPPORTED_ALGORITHM. Never a benign skip and never a pass: the
   *   entry is not verified and the result is not valid. Never tamper
   *   evidence either: distinguishing it from `invalid` is the whole point,
   *   since only `invalid` means a signature was checked and failed. A result
   *   that would be valid had the checks this host refused, under algorithms
   *   this build supports, verified reads `unverifiable`, not `failed` (see
   *   `isUnverifiable`).
   * - `pending`: the entry was written under the batched signing cadence and
   *   no batch head covers it yet, inside the time the Server lets one wait.
   *   Nothing signs it so far. Not a failure and not a verified signature.
   * - `accounted`: the signature verifies under a key `distrustedKeys` names,
   *   outside what the key is trusted for, and the entry was written before a
   *   key the walk trusts retired it (dumps only). Not a failure and not a
   *   verified entry: see {@link AccountedEntry}.
   */
  state: 'ok' | 'invalid' | 'unsigned' | 'skipped' | 'not-checked' | 'decode-fail' | 'unsupported' | 'accounted' | 'pending';
  /** Provenance of the key the signature was checked against ('ok' / 'invalid'). */
  keySource?: KeySource;
}

export interface ChainEntryResult {
  scopeId: string;
  position: number;
  valid: boolean;
  failure?: { code: FailureCode; detail: string };
  /** Set, with `valid: true` and signature `accounted`, on an entry the distrust entry accounts for. */
  accounted?: { code: AccountedEntryCode; detail: string };
  signature: SignatureOutcome['state'];
  keySource?: KeySource;
  /** True on an entry signed through a batch head rather than by its own signature. */
  batched?: boolean;
  /**
   * On an entry an Ed25519, ES256 or ES384 key signed, when the walk trusts an
   * ML-DSA key: `sealed` when it sits at or below its chain's leaf in the
   * history seal covering that key, `unsealed` when no seal covers the key.
   * An unsealed entry is valid and rests on its classical signature alone.
   */
  historySeal?: 'sealed' | 'unsealed';
}

/** The code an {@link AccountedEntry} carries. Not a {@link FailureCode}: it never fails a verdict. */
export const ACCOUNTED_ENTRY_CODE = 'CHAIN_SIGNED_BY_DISTRUSTED_KEY';
export type AccountedEntryCode = typeof ACCOUNTED_ENTRY_CODE;

/**
 * A chain entry of a dump whose signature verifies under a key
 * `distrustedKeys` names, that falls outside what the key is trusted for
 * (the key is unanchored, or the entry was written at or after its cutoff),
 * and that was written before a key the walk trusts retired it. The distrust
 * entry and that retirement account for it, as the Server's scan lists it in
 * `distrustedEntries`: it is listed, it is not verified, and it fails
 * nothing. An entry written after that retirement, or under a distrusted key
 * no trusted key has retired, fails as before (CHAIN_SIGNING_KEY_UNANCHORED
 * or CHAIN_KEY_EXPIRED). An audit export never carries one.
 *
 * `chain` and `recordId`/`orgId` name the chain as the Server does: a record
 * chain by its record id, the platform-ops chain (record id
 * 00000000-0000-0000-0000-000000000000) as `admin`, and an org's schema chain
 * (`schema:<orgId>`, `schema:__platform__` for the platform's) as `schema`.
 */
export interface AccountedEntry {
  code: AccountedEntryCode;
  chain: 'record' | 'admin' | 'schema';
  recordId: string | null;
  orgId: string | null;
  /** The chain's scope as the walk was given it (a record id, or a dump's `chain_key`). */
  scopeId: string;
  position: number;
  keyId: string;
  detail: string;
}

const PLATFORM_OPS_RECORD_ID = '00000000-0000-0000-0000-000000000000';

/** Name a chain scope (a record id or a dump `chain_key`) as {@link AccountedEntry} does. */
export function chainOfScope(scopeId: string): Pick<AccountedEntry, 'chain' | 'recordId' | 'orgId'> {
  if (scopeId.startsWith('schema:')) {
    const org = scopeId.slice('schema:'.length);
    return { chain: 'schema', recordId: null, orgId: org === '__platform__' ? null : org };
  }
  if (scopeId.toLowerCase() === PLATFORM_OPS_RECORD_ID) return { chain: 'admin', recordId: null, orgId: null };
  return { chain: 'record', recordId: scopeId, orgId: null };
}

export interface ChainResult {
  scopeId: string;
  valid: boolean;
  totalEntries: number;
  /**
   * Entries that passed every check. A batched entry no head covers yet
   * (`signature: 'pending'`) is not one: it counts toward `valid` and in
   * `signatureCoverage.pending`, and not here.
   */
  verifiedEntries: number;
  brokenAt?: { position: number; code: FailureCode; detail: string };
  entries: ChainEntryResult[];
  /**
   * Entries the distrust entry accounts for (see {@link AccountedEntry}), in
   * chain order. They count toward `valid` and not toward `verifiedEntries`
   * or `signatureCoverage.signed`.
   */
  accounted: AccountedEntry[];
  signatureCoverage: SignatureCoverage;
  /** Which input-gated checks actually ran on this chain vs were skipped for absent input. */
  optionalChecks: Record<OptionalCheck, CheckApplicability>;
  /** How many signature checks resolved against supplied vs embedded keys. */
  keyProvenance: { supplied: number; embedded: number };
  /**
   * Agent signatures on this chain. `present` counts entries that passed
   * every other check and whose signed payload carries
   * `predicate.on_behalf_of.agent_signature`; `verified`
   * counts those re-checked against a caller-supplied cert key and found
   * good. `present > verified` on a valid chain means some were not checked
   * (no key supplied, or the identity was a caller assertion), never that
   * they failed.
   */
  agentSignatures: { present: number; verified: number };
  /**
   * Federation messages sealed on this chain (`payload.wire` on a receiving
   * Server's FEDERATION_* entries). `present` counts entries that passed every
   * other check and carry one, each held to its own body hash and to the entry
   * that carries it; `verified` counts those whose sealed signature was also
   * checked under a `federationKeys` entry for the sending hub and found good;
   * `failed` counts those that failed a check (a body hash, the entry, or the
   * signature under the key given for the hub). `present - verified - failed`
   * is the messages from a hub with no key supplied. `afterRetirement`
   * counts verified ones sealed under a key the sender's history retired
   * before the sender signed the message (see `FederationWireOutcome`): in
   * order when the receiver revoked the peer after them, so check its
   * `federation.peer_revoked` audit row.
   */
  federationWire: { present: number; verified: number; failed: number; afterRetirement: number };
  /**
   * Evidence bodies an `?evidence=true` export inlines (`entries[].evidence`
   * on COMPLETION_SUBMITTED and DISPUTE_EVIDENCE). `present` counts entries
   * that passed every other check and carry one; `verified` those whose body
   * hashes, under RFC 8785 and SHA-256, to the signed `payload.evidenceHash`
   * or `payload.payloadHash`; `clientHashed` those on an encrypted-mode
   * completion (`payload.verifiedBy: "client"`), whose signed hash covers a
   * cleartext the export does not carry, so the inlined ciphertext cannot be
   * re-bound offline; `failed` those that did not hash to it, or sit where
   * nothing signed binds a body. Always zero on a dump, which carries none.
   */
  evidenceBinding: EvidenceBindingCounts;
  /** How entries classical keys signed stand against the artifact's history seals; all zero when no seal policy applies. */
  historySeal: HistorySealCounts;
}

/**
 * How many entries carried a verified signature (`signed`), none by design
 * (`skipped`: written before the install began signing), or none yet
 * (`pending`: a batched entry still waiting for its batch head). `batched`
 * counts the `signed` entries that are signed through a batch head rather
 * than by a signature of their own.
 */
export interface SignatureCoverage {
  signed: number;
  unsigned: number;
  skipped: number;
  total: number;
  pending: number;
  batched: number;
}

/** See {@link ChainResult.evidenceBinding}. */
export interface EvidenceBindingCounts {
  present: number;
  verified: number;
  clientHashed: number;
  failed: number;
}

export interface VerifyChainOptions {
  /** Require every entry's signingKeyId to equal this id (else CHAIN_KEY_POLICY_VIOLATION). */
  requireKeyId?: string;
  /**
   * Refuse to verify against keys shipped inside the artifact: an entry whose
   * only available key is `embedded` fails CHAIN_KEY_POLICY_VIOLATION. This
   * says where a key came from, not that it is trusted; a key the Server
   * serves comes from its database. Anchor keys with `computeKeyTrust` /
   * `applyKeyTrust` for that.
   */
  requireSuppliedKeys?: boolean;
  /**
   * Agent cert keys (see `buildAgentKeyRegistry`). When an entry's signed
   * payload carries a Server-validated `on_behalf_of.agent_signature` and its
   * sealed cert thumbprint matches a key here, the signature is re-verified
   * offline; a failure is CHAIN_AGENT_SIGNATURE_INVALID.
   */
  agentKeys?: AgentKeyRegistry;
  /**
   * Sending hubs' federation keys (see `buildFederationKeyRegistry`). An entry
   * that seals a peer's message (`payload.wire`) from a hub listed here has
   * that message's signature re-verified under the key; a failure is
   * CHAIN_FEDERATION_WIRE_INVALID. The hash and the entry's agreement with
   * the sealed body are checked on every sealed message, with or without a key.
   */
  federationKeys?: FederationKeyRegistry;
  /**
   * Accept a sealed federation message signed by a key its sender's history
   * had retired before the message was signed (beyond the clock-skew
   * allowance), counting it in `federationWire.afterRetirement`. For the short
   * gap while a publisher restarts onto its new key. Without it such a
   * message fails CHAIN_FEDERATION_WIRE_INVALID.
   */
  allowAfterRetirement?: boolean;
  /**
   * The instant this install began signing: the earliest `activatedAt` across
   * its whole signing key set, retired keys included. An entry with a null
   * `signingKeyId` whose `createdAt` is at or after it fails
   * CHAIN_ENTRY_UNSIGNED.
   *
   * Omitted, it is derived from `keys` (`earliestKeyActivation`), which is
   * right whenever `keys` is the whole key set, as it is on the dump path.
   * Pass it when the caller knows windows for keys it has no public key for.
   * `null` says the key set carries no activation time, so only the other
   * half of the rule (an unsigned entry after a signed one) applies. A string
   * that does not parse as a date throws `TypeError` rather than silently
   * switching the check off.
   */
  signingSince?: string | null;
  /**
   * The artifact's batch heads, judged (see `buildBatchHeadRegistry`). An
   * entry carrying the batch marker is verified through its inclusion proof
   * and the head it names here.
   */
  batchHeads?: BatchHeadRegistry;
  /**
   * The instant from which a batched entry with no inclusion proof is still
   * inside the time the Server lets it wait for a head: the instant the
   * artifact was cut, less `BATCH_PENDING_GRACE_SECONDS`. An unattested entry
   * written at or after it is `pending`; one written before it, or when this
   * is absent or null, fails BATCH_UNATTESTED. Throws `TypeError` when it is
   * a string that does not parse.
   */
  batchPendingSince?: string | null;
  /**
   * The artifact's history seals, judged (see `planHistorySeals`). With it,
   * every entry a classical key signed is held to the seal covering that key.
   */
  historySeals?: HistorySealPlan;
  /**
   * This chain's inclusion proof in each seal, by seal id (lowercase); null or
   * absent where the seal has no leaf for the chain.
   */
  historySealProofs?: ReadonlyMap<string, HistorySealProofInput | null>;
  /**
   * Walk the entries as a run of positions inside a longer chain rather than
   * as the whole chain: the first entry is expected at `startPosition` and
   * links to `previousHash`, the hash of the entry before it, which the
   * artifact does not carry. Every entry is held to the same checks as on a
   * whole chain; what lies below `startPosition` is not examined. A run that
   * starts above position 1 with a null `previousHash` fails its first entry
   * CHAIN_LINK_BROKEN. `openEnd` says the artifact does not establish the
   * chain's tip, so a history seal whose sealed position lies above the last
   * entry is not compared with an entry. Omitted, the chain starts at
   * position 1 and its last entry is its tip.
   */
  slice?: { startPosition: number; previousHash: string | null; openEnd?: boolean };
}

/**
 * The earliest `activatedAt` among `keys`, as the ISO string it was given in,
 * or `null` when no key carries a parseable one. This is the instant from
 * which the Server treats every chain entry and checkpoint as required to be
 * signed; pass every key the verifier knows, retired ones included, since the
 * Server reads it as `min(activated_at)` over its whole key registry.
 */
export function earliestKeyActivation(
  keys: Iterable<{ activatedAt?: string | null }>,
): string | null {
  let earliest: { at: number; iso: string } | null = null;
  for (const k of keys) {
    if (typeof k.activatedAt !== 'string') continue;
    const at = instantMs(k.activatedAt);
    if (Number.isNaN(at)) continue;
    if (earliest === null || at < earliest.at) earliest = { at, iso: k.activatedAt };
  }
  return earliest?.iso ?? null;
}

/**
 * Whether a row with no signing key id, written at `writtenAt`, falls inside
 * the era in which the install signs everything: at or after `signingSince`
 * (see `earliestKeyActivation`). This is the rule for an unsigned checkpoint
 * (CHECKPOINT_UNSIGNED) and an unsigned read-log leaf or tree head, and the
 * time half of the rule for an unsigned entry (CHAIN_ENTRY_UNSIGNED).
 *
 * False when `signingSince` is absent or unparseable: with no instant from
 * which the install signs, nothing has to be signed. True when `signingSince`
 * is known and `writtenAt` is missing or not strict RFC 3339: the Server times every
 * row, so a row with no readable time was edited, and it cannot be placed
 * before signing began. It fails closed rather than reading as early history.
 */
export function writtenWhileSigning(
  writtenAt: unknown,
  signingSince: string | null | undefined,
): boolean {
  if (typeof signingSince !== 'string') return false;
  const since = instantMs(signingSince);
  if (Number.isNaN(since)) return false;
  const written = typeof writtenAt === 'string' ? rfc3339Ms(writtenAt) : Number.NaN;
  if (Number.isNaN(written)) return true;
  return written >= since;
}

/** Whether `value` is a strict RFC 3339 instant the walk can place. */
function isInstant(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(rfc3339Ms(value));
}

/**
 * The order the walk sorts entries in: by `chainPosition`, an entry whose
 * position is not a safe integer after every one whose is, ties in input
 * order. Such an entry then fails CHAIN_POSITION_GAP at its place.
 */
function positionKey(position: unknown): number {
  return Number.isSafeInteger(position) ? (position as number) : Number.POSITIVE_INFINITY;
}

/** What the walk knows about whether an unsigned entry was allowed at this point. */
interface MustSign {
  /** An earlier entry in this chain carries a signing key id. */
  signedBefore: boolean;
  /** `VerifyChainOptions.signingSince`, resolved. */
  signingSince: string | null;
}

/** How the entries classical keys signed stand against the history seals. */
export interface HistorySealCounts {
  /** Entries at or below their chain's leaf in the seal covering their key. */
  sealed: number;
  /** Valid entries under a classical key that no seal covers. */
  unsealed: number;
  /** Each such key, once, with what would seal it. */
  unsealedKeys: Array<{ keyId: string; detail: string }>;
}

/** What `verifyEntry` reads to judge a batched entry. */
interface BatchContext {
  heads: BatchHeadRegistry;
  pendingSince: string | null;
}

/**
 * Verify a single hash chain. `entries` are all the entries for one scope; they
 * are sorted by chainPosition internally (so a reordered export array still
 * validates the true chain; tampering surfaces through the hash links).
 */
export function verifyChain(
  entries: readonly NormalizedEntry[],
  keys: KeyRegistry,
  options: VerifyChainOptions = {},
): ChainResult {
  assertKnownOptions('verifyChain', options, ['requireKeyId', 'requireSuppliedKeys', 'agentKeys', 'federationKeys', 'allowAfterRetirement', 'signingSince', 'batchHeads', 'batchPendingSince', 'historySeals', 'historySealProofs', 'slice'] satisfies ReadonlyArray<keyof VerifyChainOptions>);
  const start = options.slice?.startPosition ?? 1;
  if (!Number.isSafeInteger(start) || start < 1
    || (options.slice !== undefined && options.slice.previousHash !== null && typeof options.slice.previousHash !== 'string')
    || (options.slice?.openEnd !== undefined && typeof options.slice.openEnd !== 'boolean')) {
    throw new TypeError(`slice must be { startPosition: a positive integer, previousHash: a string or null, openEnd?: a boolean } (got ${JSON.stringify(options.slice)}).`);
  }
  const scopeId = entries[0]?.scopeId ?? '(empty)';
  const sorted = entries
    .map((entry, at) => ({ entry, at, key: positionKey(entry.chainPosition) }))
    .sort((a, b) => (a.key === b.key ? a.at - b.at : a.key < b.key ? -1 : 1))
    .map(({ entry }) => entry);

  const entryResults: ChainEntryResult[] = [];
  const coverage: SignatureCoverage = { signed: 0, unsigned: 0, skipped: 0, total: sorted.length, pending: 0, batched: 0 };
  const optionalChecks: Record<OptionalCheck, CheckApplicability> = {
    payload_binding: 'skipped_no_input',
    oidc_actor: 'skipped_no_input',
    actor_attribution: 'skipped_no_input',
    key_temporal: 'skipped_no_input',
    agent_signature: 'skipped_no_input',
    key_anchoring: 'skipped_no_input',
    federation_wire: 'skipped_no_input',
    evidence_binding: 'skipped_no_input',
    history_seal: 'skipped_no_input',
  };
  const keyProvenance = { supplied: 0, embedded: 0 };
  const agentSignatures = { present: 0, verified: 0 };
  const federationWire = { present: 0, verified: 0, failed: 0, afterRetirement: 0 };
  const evidenceBinding: EvidenceBindingCounts = { present: 0, verified: 0, clientHashed: 0, failed: 0 };
  const historySeal: HistorySealCounts = { sealed: 0, unsealed: 0, unsealedKeys: [] };
  let verifiedEntries = 0;
  // Batched entries no head covers yet that passed every other check.
  let awaitingHead = 0;
  let brokenAt: ChainResult['brokenAt'];
  const accounted: AccountedEntry[] = [];

  if (sorted.length === 0) {
    return {
      scopeId,
      valid: false,
      totalEntries: 0,
      verifiedEntries: 0,
      brokenAt: { position: 0, code: 'CHAIN_EMPTY', detail: 'No entries to verify.' },
      entries: [],
      accounted: [],
      signatureCoverage: coverage,
      optionalChecks,
      keyProvenance,
      agentSignatures,
      federationWire,
      evidenceBinding,
      historySeal,
    };
  }

  let signingSince: string | null;
  if (options.signingSince === undefined) {
    signingSince = earliestKeyActivation(keys.values());
  } else {
    signingSince = options.signingSince;
    if (signingSince !== null && Number.isNaN(instantMs(signingSince))) {
      throw new TypeError(`signingSince must be an RFC 3339 instant or null (got ${JSON.stringify(signingSince)}).`);
    }
  }
  const mustSign: MustSign = { signedBefore: false, signingSince };
  const pendingSince = options.batchPendingSince ?? null;
  if (pendingSince !== null && Number.isNaN(instantMs(pendingSince))) {
    throw new TypeError(`batchPendingSince must be an RFC 3339 instant or null (got ${JSON.stringify(pendingSince)}).`);
  }
  for (const entry of entries) {
    const own = entry.batchPendingSince;
    if (own !== undefined && own !== null && (typeof own !== 'string' || Number.isNaN(instantMs(own)))) {
      throw new TypeError(`An entry's batchPendingSince must be an RFC 3339 instant or null (got ${JSON.stringify(own)}).`);
    }
  }
  const batchContext: BatchContext = { heads: options.batchHeads ?? new Map(), pendingSince };

  // This chain's leaf in each seal, resolved once: the proof must reach the
  // signed root, and the entry this chain holds at the sealed position must be
  // the one the leaf names. That second half is what binds the entries below
  // the tip, through the hash chain, to the ML-DSA-signed root.
  const sealChainKey = sorted[0]?.batchChainKey ?? scopeId;
  const sealLeaves = new Map<string, HistorySealLeaf>();
  const sealLeafOf = (seal: Parameters<typeof resolveHistorySealLeaf>[0]): HistorySealLeaf => {
    const id = seal.id.toLowerCase();
    const known = sealLeaves.get(id);
    if (known) return known;
    let leaf = resolveHistorySealLeaf(seal, sealChainKey, options.historySealProofs?.get(id));
    // A sealed tip below a run that starts above position 1, or above the
    // last entry of a run whose tip is not established, is outside the run:
    // there is nothing here to compare it with, and the caller reads such a
    // run as a slice of its chain.
    const outside = leaf.state === 'ok' && (leaf.chainPosition < start || (options.slice?.openEnd === true && leaf.chainPosition - start >= sorted.length));
    if (leaf.state === 'ok' && !outside) {
      const tip = sorted[leaf.chainPosition - start];
      if (!tip) {
        leaf = { state: 'invalid', detail: `History seal ${seal.id} seals this chain at position ${leaf.chainPosition}, and the artifact carries ${sorted.length} entries: the sealed entry is not here to compare.` };
      } else if (tip.payloadHash !== leaf.entryHash) {
        leaf = { state: 'invalid', detail: `History seal ${seal.id} seals this chain at position ${leaf.chainPosition} with entry hash ${leaf.entryHash.slice(0, 16)}..., and the entry at that position hashes to ${String(tip.payloadHash).slice(0, 16)}...` };
      }
    }
    sealLeaves.set(id, leaf);
    return leaf;
  };

  const unbound = { payload: false, federation: false };
  let previousHash: string | null = options.slice?.previousHash ?? null;
  for (let i = 0; i < sorted.length; i++) {
    const entry = sorted[i];
    const expectedPosition = start + i;
    let result = i === 0 && start > 1 && previousHash === null
      ? fail(scopeId, start, 'CHAIN_LINK_BROKEN', `The run starts at position ${start} and its first entry names no previous entry: only position 1 links to nothing.`)
      : verifyEntry(
        entry,
        expectedPosition,
        previousHash,
        keys,
        options,
        optionalChecks,
        mustSign,
        batchContext,
      );
    // As the Server's walk does: any earlier row naming a key, whatever its own
    // verdict, means this chain was already being signed.
    if (entry.signingKeyId !== null) mustSign.signedBefore = true;
    if (result.valid && result.accounted === undefined) {
      result = checkAgentSignature(entry, result, options.agentKeys, optionalChecks, agentSignatures);
    }
    if (result.valid && result.accounted === undefined && entry.binding === undefined && entry.bindingRequired !== undefined) {
      unbound.payload = true;
      if (entry.bindingRequired.federationWire) unbound.federation = true;
      result = failAfterSignature(entry, result, 'CHAIN_PAYLOAD_BINDING_MISMATCH', entry.bindingRequired.detail);
    }
    if (result.valid && result.accounted === undefined && entry.binding !== undefined) {
      result = checkSealedFederationWire(entry, result, options.federationKeys, optionalChecks, federationWire, options.allowAfterRetirement === true);
    }
    if (result.valid && result.accounted === undefined && entry.inlinedEvidence !== undefined) {
      result = checkInlinedEvidence(entry, entry.inlinedEvidence.value, result, optionalChecks, evidenceBinding);
    }
    if (result.valid && result.accounted === undefined && entry.signingKeyId !== null && options.historySeals !== undefined) {
      const cover = options.historySeals.coverOf(entry.signingKeyId);
      if (cover !== null) {
        optionalChecks.history_seal = 'applied';
        if (cover.state === 'unsealed') {
          result = { ...result, historySeal: 'unsealed' };
          historySeal.unsealed++;
          if (!historySeal.unsealedKeys.some((k) => k.keyId === entry.signingKeyId)) historySeal.unsealedKeys.push({ keyId: entry.signingKeyId, detail: cover.detail });
        } else if (cover.state === 'unsupported') {
          result = failAfterSignature(entry, result, 'CHAIN_UNSUPPORTED_ALGORITHM', cover.detail);
        } else if (cover.state === 'invalid') {
          result = failAfterSignature(entry, result, 'HISTORY_SEAL_INVALID', cover.detail);
        } else {
          const leaf = sealLeafOf(cover.seal);
          if (leaf.state === 'missing') {
            result = failAfterSignature(entry, result, 'HISTORY_SEAL_MISSING_CHAIN', `Entry is signed by key ${entry.signingKeyId}, and history seal ${cover.seal.id}, which covers that key, has no leaf for this chain.`);
          } else if (leaf.state === 'invalid') {
            result = failAfterSignature(entry, result, 'HISTORY_SEAL_INVALID', leaf.detail);
          } else if (expectedPosition > leaf.chainPosition) {
            result = failAfterSignature(entry, result, 'HISTORY_SEAL_EXCEEDED', `Entry at position ${expectedPosition} is signed by key ${entry.signingKeyId}, and history seal ${cover.seal.id}, which covers that key, sealed this chain at position ${leaf.chainPosition}.`);
          } else {
            result = { ...result, historySeal: 'sealed' };
            historySeal.sealed++;
          }
        }
      }
    }
    entryResults.push(result);

    if (result.accounted !== undefined) {
      accounted.push({
        code: result.accounted.code,
        ...chainOfScope(scopeId),
        scopeId,
        position: result.position,
        keyId: entry.signingKeyId ?? '',
        detail: result.accounted.detail,
      });
    } else if (result.valid) {
      if (result.signature === 'pending') awaitingHead++;
      else verifiedEntries++;
    } else if (!brokenAt && result.failure) {
      brokenAt = { position: result.position, code: result.failure.code, detail: result.failure.detail };
    }

    switch (result.signature) {
      case 'ok':
        coverage.signed++;
        if (result.batched === true) coverage.batched++;
        if (result.keySource === 'supplied') keyProvenance.supplied++;
        else if (result.keySource === 'embedded') keyProvenance.embedded++;
        break;
      case 'unsigned':
        coverage.unsigned++;
        break;
      case 'skipped':
        coverage.skipped++;
        break;
      case 'pending':
        coverage.pending++;
        break;
      // 'not-checked' / 'invalid' / 'decode-fail' / 'unsupported' are failure
      // states: the entry is already counted as broken, so it contributes to
      // no coverage bucket.
      default:
        break;
    }

    previousHash = entry.payloadHash;
  }

  // A check some entry could not take part in is not a check that ran.
  if (unbound.payload) optionalChecks.payload_binding = 'not_checked';
  if (unbound.federation) optionalChecks.federation_wire = 'not_checked';

  // The caller walked the key statements (every key carries a verdict), but no
  // entry got as far as the anchoring check.
  if (optionalChecks.key_anchoring === 'skipped_no_input' && [...keys.values()].some((k) => k.trust !== undefined)) {
    optionalChecks.key_anchoring = 'not_checked';
  }

  return {
    scopeId,
    valid: verifiedEntries + accounted.length + awaitingHead === sorted.length,
    totalEntries: sorted.length,
    verifiedEntries,
    brokenAt,
    entries: entryResults,
    accounted,
    signatureCoverage: coverage,
    optionalChecks,
    keyProvenance,
    agentSignatures,
    federationWire,
    evidenceBinding,
    historySeal,
  };
}

/** The payload field each entry type signs an inlined evidence body's hash under. */
const EVIDENCE_HASH_FIELD: Readonly<Record<string, string>> = {
  COMPLETION_SUBMITTED: 'evidenceHash',
  DISPUTE_EVIDENCE: 'payloadHash',
};

/**
 * Re-bind an inlined evidence body to the hash its entry signs, on an entry
 * that already passed every other check (so `binding.payload` is what the
 * Server signed): SHA-256 hex over the RFC 8785 form of the body, the
 * Server's `hashPayload`, against `payload.evidenceHash` (completion) or
 * `payload.payloadHash` (dispute evidence). An encrypted-mode completion
 * signs a hash its submitter computed over the cleartext, and the export
 * inlines the ciphertext, so it is counted and left unbound.
 */
function checkInlinedEvidence(
  entry: NormalizedEntry,
  body: unknown,
  result: ChainEntryResult,
  optionalChecks: Record<OptionalCheck, CheckApplicability>,
  counts: EvidenceBindingCounts,
): ChainEntryResult {
  optionalChecks.evidence_binding = 'applied';
  counts.present++;
  const failed = (detail: string): ChainEntryResult => {
    counts.failed++;
    return failAfterSignature(entry, result, 'CHAIN_EVIDENCE_BINDING_MISMATCH', detail);
  };
  if (entry.binding === undefined) {
    return failed('The entry inlines an evidence body but carries no payload, so no signed hash binds the body to the chain.');
  }
  const { entryType, payload } = entry.binding;
  const field = EVIDENCE_HASH_FIELD[entryType];
  if (field === undefined) {
    return failed(`A ${entryType} entry inlines an evidence body. The Server inlines evidence only on COMPLETION_SUBMITTED and DISPUTE_EVIDENCE entries, and nothing this entry signs binds a body.`);
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return failed(`The inlined evidence is ${body === null ? 'null' : Array.isArray(body) ? 'an array' : typeof body}, not the JSON object the entry's payload.${field} was computed over.`);
  }
  const signed = payload[field];
  if (typeof signed !== 'string' || !/^[0-9a-f]{64}$/i.test(signed)) {
    return failed(`The entry inlines an evidence body but signs no payload.${field} to bind it to.`);
  }
  if (entryType === 'COMPLETION_SUBMITTED' && payload.verifiedBy === 'client') {
    counts.clientHashed++;
    return result;
  }
  const digest = createHash('sha256').update(canonicalizeJson(body), 'utf8').digest('hex');
  if (digest !== signed.toLowerCase()) {
    return failed(`The inlined evidence body hashes to ${digest} under RFC 8785 and SHA-256, and the entry signs payload.${field} ${signed.toLowerCase()}: the body was edited after export, or is not the one submitted.`);
  }
  counts.verified++;
  return result;
}

/**
 * The sealed federation message on an entry that already passed every other
 * check (so `binding.payload` is what the receiver signed): its body hash,
 * its agreement with the entry, and, under a supplied key for the sending
 * hub, its signature. See `federation-wire.ts`.
 */
function checkSealedFederationWire(
  entry: NormalizedEntry,
  result: ChainEntryResult,
  federationKeys: FederationKeyRegistry | undefined,
  optionalChecks: Record<OptionalCheck, CheckApplicability>,
  counts: { present: number; verified: number; failed: number; afterRetirement: number },
  allowAfterRetirement: boolean,
): ChainEntryResult {
  if (entry.binding === undefined) return result;
  const wire = extractFederationWire(entry.binding.payload);
  if (wire === null) return result;
  optionalChecks.federation_wire = 'applied';
  if (wire === 'malformed') {
    return failAfterSignature(
      entry,
      result,
      'CHAIN_FEDERATION_WIRE_INVALID',
      'payload.wire is present but is not a sealed federation message (an object with scheme, senderHubId, senderPublicKey, recipientHubId, method, path, bodyHash, timestamp, nonce, signature and an object body).',
    );
  }
  counts.present++;
  const outcome = checkFederationWire(entry.binding.entryType, entry.binding.recordId, entry.binding.payload, wire, federationKeys, { allowAfterRetirement });
  if (outcome.outcome === 'ok') {
    if (outcome.signatureChecked) counts.verified++;
    if (outcome.afterRetirement) counts.afterRetirement++;
    return result;
  }
  if (outcome.outcome === 'unchecked') return result;
  counts.failed++;
  return failAfterSignature(
    entry,
    result,
    outcome.outcome === 'unsupported' ? 'CHAIN_UNSUPPORTED_ALGORITHM' : 'CHAIN_FEDERATION_WIRE_INVALID',
    outcome.detail,
  );
}

/** Whether a sealed `alg` names another algorithm than the cert key's own. */
function agentSignatureLabelDiffers(spki: string, alg: unknown): boolean {
  const name = agentKeyAlgorithm(spki)?.name;
  return name !== undefined && alg !== (name === 'Ed25519' ? 'EdDSA' : name);
}

/**
 * Offline re-check of a sealed agent signature, on an entry that already
 * passed every other check (so its payload is the Server's signed bytes).
 *
 * Runs only on a Server-validated identity (`on_behalf_of.validated: true`).
 * On a caller-asserted one, entries written before the Server sealed these
 * fields itself carry them as caller passthrough, and the marker telling the
 * two apart is a column neither the export nor the dump publishes, so a
 * failure there could not be told from a claim nobody ever checked.
 */
function checkAgentSignature(
  entry: NormalizedEntry,
  result: ChainEntryResult,
  agentKeys: AgentKeyRegistry | undefined,
  optionalChecks: Record<OptionalCheck, CheckApplicability>,
  counts: { present: number; verified: number },
): ChainEntryResult {
  const parts = decodeCoseSign1(Buffer.from(entry.coseSign1, 'base64'));
  if (!parts) return result;
  const claim = extractAgentSignatureClaim(parts.payloadBstr);
  if (claim === null) return result;
  counts.present++;
  if (!claim.validated || !agentKeys || claim.certThumbprint === null) return result;
  const spki = agentKeys.get(claim.certThumbprint);
  if (spki === undefined) return result;

  optionalChecks.agent_signature = 'applied';
  const outcome = verifyAgentSignature(spki, claim);
  if (outcome === 'ok') {
    counts.verified++;
    return result;
  }
  const certLabel = claim.certId ?? claim.certThumbprint;
  if (outcome === 'unsupported') {
    return failAfterSignature(
      entry,
      result,
      'CHAIN_UNSUPPORTED_ALGORITHM',
      `Agent signature for cert ${certLabel} could not be checked: this host cannot compute ${refusedAgentAlgorithm(spki)}. Not verified, and not tamper evidence.`,
    );
  }
  return failAfterSignature(
    entry,
    result,
    'CHAIN_AGENT_SIGNATURE_INVALID',
    outcome === 'malformed'
      ? `Sealed agent_signature for cert ${certLabel} has a shape nothing can verify (alg must be ML-DSA-87, ML-DSA-65, ES384 or EdDSA, content_hash sha256:<hex64>, signature standard base64 at the algorithm's length).`
      : `Sealed agent_signature for cert ${certLabel} does not verify under the supplied key with thumbprint ${claim.certThumbprint}${agentSignatureLabelDiffers(spki, claim.alg) ? `: it is sealed as ${String(claim.alg)}, and that key is ${agentKeyAlgorithm(spki)?.name ?? 'another algorithm'}` : ''}.`,
  );
}

function accountedResult(scopeId: string, position: number, detail: string): ChainEntryResult {
  return { scopeId, position, valid: true, accounted: { code: ACCOUNTED_ENTRY_CODE, detail }, signature: 'accounted' };
}

/** The registry declares an algorithm for the key that its key material does not commit to. */
function declaredAlgorithmLies(key: VerificationKey): boolean {
  if (typeof key.algorithm !== 'string') return false;
  const keyAlg = resolveKeyAlgorithm(key.spkiBase64);
  return typeof keyAlg === 'object' && keyAlg.name.toLowerCase() !== key.algorithm.toLowerCase();
}

function fail(
  scopeId: string,
  position: number,
  code: FailureCode,
  detail: string,
  signature: SignatureOutcome['state'] = 'not-checked',
  keySource?: KeySource,
): ChainEntryResult {
  return { scopeId, position, valid: false, failure: { code, detail }, signature, ...(keySource !== undefined ? { keySource } : {}) };
}

/**
 * Fail an entry a check after the signature check refused: it keeps the
 * signature state and the key it verified under, so `keyProvenance` still
 * counts every signed entry (`signed = supplied + embedded`).
 */
function failAfterSignature(entry: NormalizedEntry, result: ChainEntryResult, code: FailureCode, detail: string): ChainEntryResult {
  const failed = fail(entry.scopeId, result.position, code, detail, result.signature, result.keySource);
  // The signature state survives a later failure, so how it was signed does too.
  return result.batched === true ? { ...failed, batched: true } : failed;
}

function verifyEntry(
  entry: NormalizedEntry,
  expectedPosition: number,
  expectedPrevHash: string | null,
  keys: KeyRegistry,
  options: VerifyChainOptions,
  optionalChecks: Record<OptionalCheck, CheckApplicability>,
  mustSign: MustSign,
  batchContext: BatchContext,
): ChainEntryResult {
  const { scopeId } = entry;

  if (entry.chainPosition !== expectedPosition) {
    return fail(
      scopeId,
      entry.chainPosition,
      'CHAIN_POSITION_GAP',
      `Expected chainPosition ${expectedPosition}, got ${entry.chainPosition}.`,
    );
  }

  if (typeof entry.coseSign1 !== 'string' || typeof entry.payloadHash !== 'string' || !entry.coseSign1 || !entry.payloadHash) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_MALFORMED_ENTRY',
      'Entry is missing coseSign1 or payloadHash, or carries one that is not a string.',
    );
  }

  const envelopeBytes = Buffer.from(entry.coseSign1, 'base64');
  const recomputed = sha256Hex(envelopeBytes);
  if (recomputed !== entry.payloadHash) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_HASH_MISMATCH',
      `sha256(cose_sign1) ${recomputed.slice(0, 16)}... does not match stored payloadHash ${entry.payloadHash.slice(0, 16)}...`,
    );
  }

  const expectedPrev = expectedPosition === 1 ? null : expectedPrevHash;
  if (entry.previousHash !== expectedPrev) {
    return fail(
      scopeId,
      expectedPosition,
      expectedPosition === 1 ? 'CHAIN_GENESIS_INVALID' : 'CHAIN_LINK_BROKEN',
      `Expected previousHash=${expectedPrev ?? 'null'}, got ${entry.previousHash ?? 'null'}.`,
    );
  }

  const parts = decodeCoseSign1(envelopeBytes);
  if (!parts) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_COSE_DECODE_FAILED',
      'COSE_Sign1 envelope failed to decode.',
      'decode-fail',
    );
  }

  // Cross-check the signed protected-header chain claim against the verifier's
  // OWN expected position/prev-hash (not the attacker-controllable row columns),
  // so this check stands on its own rather than depending on the position/link
  // checks above having already constrained the columns.
  const chainClaim = extractChainClaim(parts.protectedBstr);
  if (
    !chainClaim ||
    chainClaim.position !== expectedPosition ||
    chainClaim.previous_hash !== expectedPrev
  ) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_COSE_HEADER_MISMATCH',
      `Signed protected-header chain claim (position=${chainClaim?.position ?? 'null'}, prev=${chainClaim?.previous_hash ?? 'null'}) diverges from row columns (position=${entry.chainPosition}, prev=${entry.previousHash ?? 'null'}).`,
    );
  }

  // Input-gated: actor attribution. The row's actorId/actorOwnerId columns are
  // the projection a report displays as "who did this", and the Server's own
  // export guide names them as the trustworthy attribution while listing only
  // actorDisplayName / actorOwnerType / humanReadableLabel as unsigned. They
  // are signature-covered, at CWT_Claims label 15 -> private label -65539, so
  // a rewritten column is a re-attribution of the action to another actor and
  // must not verify. Same shape as the signed-kid check above: compare the
  // column against the signed claim, and skip only when one side is absent
  // (an older Server that never carried the claim, or an artifact that does
  // not carry the columns).
  const attribution = entry.actorAttribution;
  if (attribution) {
    const actorClaim = extractActorClaim(parts.protectedBstr);
    if (actorClaim) {
      optionalChecks.actor_attribution = 'applied';
      const mismatches: string[] = [];
      if (attribution.actorId !== null && attribution.actorId !== actorClaim.key_id) {
        mismatches.push(`actorId=${attribution.actorId} vs signed ${actorClaim.key_id}`);
      }
      if (attribution.actorOwnerId !== null && attribution.actorOwnerId !== actorClaim.owner_id) {
        mismatches.push(`actorOwnerId=${attribution.actorOwnerId} vs signed ${actorClaim.owner_id}`);
      }
      if (attribution.actorRole !== null && attribution.actorRole !== actorClaim.role) {
        mismatches.push(`actorRole=${attribution.actorRole} vs signed ${actorClaim.role}`);
      }
      if (mismatches.length > 0) {
        return fail(
          scopeId,
          expectedPosition,
          'CHAIN_ACTOR_ATTRIBUTION_MISMATCH',
          `Row actor columns diverge from the signature-covered actor claim (${mismatches.join('; ')}).`,
        );
      }
    }
  }

  // Input-gated: binding-integrity. Runs whenever the row payload is present:
  // the dump always carries it, and the export now carries it too (Server ≥ v0.26.x).
  if (entry.binding) {
    optionalChecks.payload_binding = 'applied';
    const decodedRaw = decodePredicate(parts.payloadBstr);
    const rebuilt = buildPredicateForRow(
      entry.binding.recordId,
      entry.binding.entryType,
      entry.binding.payload,
    );
    const decoded = decodedRaw !== null ? stripEnvelopeExtensions(decodedRaw) : null;
    if (
      decodedRaw === null ||
      decoded === null ||
      rebuilt === null ||
      !deepEqual(rebuilt, decoded) ||
      !envelopeExtensionsMatch(entry.binding.payload, decodedRaw, entry.binding.extensionsProjected === true)
    ) {
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_PAYLOAD_BINDING_MISMATCH',
        'Denormalised row payload does not match the canonical projection of the signed predicate.',
      );
    }
  }

  // Input-gated: OIDC-actor cross-check. Only when the dump carried the columns.
  if (entry.oidcActor) {
    optionalChecks.oidc_actor = 'applied';
    const oidcFailure = checkOidcActor(entry.oidcActor, parts.payloadBstr, scopeId, expectedPosition);
    if (oidcFailure) return oidcFailure;
  }

  // Signature (last, so a null-key row still ran every structural check above).
  // Only a true null is the Server's unsigned-mode marker. Any other value,
  // including the empty string no Server emits, must resolve in the registry
  // and fails CHAIN_SIGNATURE_MISSING_KEY below: a truthiness shortcut here
  // would let a tampered signingKeyId:"" row skip its signature check.
  if (entry.signingKeyId === null) {
    // The Server applies the same rule. An unsigned entry is reduced
    // coverage only where the install had not yet begun to sign: before any
    // signed entry in this chain, and before the earliest key activation.
    // Anywhere else no process of the install could have written it; it is
    // what a writer holding no key leaves on the tip, or a signed row whose
    // key id was nulled. Checked ahead of the caller's key policy because it
    // is evidence about the chain itself, whatever policy the run applies.
    if (mustSign.signedBefore) {
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_ENTRY_UNSIGNED',
        'Entry has no signingKeyId but follows a signed entry in the same chain.',
      );
    }
    // The Server times every entry. Without a time the walk can read, an
    // unsigned entry cannot be placed before signing began, so it is not
    // early history: it fails closed.
    if (mustSign.signingSince !== null && !isInstant(entry.createdAt)) {
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_MALFORMED_ENTRY',
        `Entry has no signingKeyId and no parseable createdAt, so it cannot be placed before the earliest signing key activation ${mustSign.signingSince}.`,
      );
    }
    if (writtenWhileSigning(entry.createdAt, mustSign.signingSince)) {
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_ENTRY_UNSIGNED',
        `Entry has no signingKeyId but was written ${entry.createdAt}, at or after the earliest signing key activation ${mustSign.signingSince}.`,
      );
    }
    // Fail closed under a key policy: a high-assurance run that requires a
    // specific key (or supplied keys) must NOT accept an unsigned/null-key
    // entry as valid; otherwise an attacker forges an entry, nulls its
    // signingKeyId, and slips past the policy the auditor explicitly set.
    if (options.requireKeyId || options.requireSuppliedKeys) {
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_KEY_POLICY_VIOLATION',
        'Entry has no signingKeyId but this run requires a signed entry (requireKeyId / requireSuppliedKeys).',
      );
    }
    return { scopeId, position: expectedPosition, valid: true, signature: 'skipped' };
  }

  if (options.requireKeyId && entry.signingKeyId !== options.requireKeyId) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_KEY_POLICY_VIOLATION',
      `Entry signingKeyId=${entry.signingKeyId} does not match required key id ${options.requireKeyId}.`,
    );
  }

  const key = keys.get(entry.signingKeyId);
  if (!key) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_SIGNATURE_MISSING_KEY',
      `No public key available for signingKeyId=${entry.signingKeyId}.`,
    );
  }

  if (options.requireSuppliedKeys && key.source !== 'supplied') {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_KEY_POLICY_VIOLATION',
      `Key ${entry.signingKeyId} is embedded in the artifact; this run requires supplied keys.`,
    );
  }

  // Signed-kid binding, ahead of every
  // question about the key, as the Server orders it. The row's signingKeyId
  // column selected the key above, but the column is a denormalized
  // convenience; the kid at protected-header label 4 is signature-covered. A
  // divergence means the column was rewritten after signing, e.g. to point
  // verification at a key the tamperer controls.
  // An accounted-for entry past its distrust cutoff (see the temporal check).
  let accountedPastCutoff: string | null = null;

  const signedKid = extractKid(parts.protectedBstr);
  if (signedKid !== null && signedKid !== entry.signingKeyId) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_SIGNING_KEY_DRIFT',
      `Row signingKeyId=${entry.signingKeyId} does not match the signature-covered kid ${signedKid} in the protected header.`,
    );
  }

  // Input-gated: key anchoring. Runs
  // when a key-statement walk marked the registry. A key nothing signed links
  // to a pinned anchor is one anything with write access to the Server's
  // database can register, so an entry under it is a forgery until shown
  // otherwise, whatever its signature says.
  if (key.trust !== undefined) {
    optionalChecks.key_anchoring = 'applied';
    if (key.trust === 'unanchored') {
      // A key the auditor distrusts, retired by a key the walk trusts: an
      // entry it signed before that retirement is accounted for, never
      // verified. Only one whose signature verifies under the key, and whose
      // key material the registry does not lie about: anything else under
      // its id is bytes the database's writer wrote.
      const bound = key.distrustSpan?.retiredAt ?? null;
      // A batched entry carries no signature of its own: the head that covers
      // it is what has to hold.
      const holds = (): boolean => {
        if (!isBatchedProtectedHeader(parts.protectedBstr)) return verifyCoseSign1(envelopeBytes, key.spkiBase64) === 'ok';
        const judged = judgeBatchedEntry(entry, expectedPosition, parts, key, batchContext);
        return judged.state === 'ok' || judged.state === 'accounted';
      };
      if (bound !== null && isInstant(entry.createdAt) && rfc3339Ms(entry.createdAt) < instantMs(bound)
        && !declaredAlgorithmLies(key) && holds()) {
        return accountedResult(scopeId, expectedPosition, `Entry written ${entry.createdAt} is signed by key ${entry.signingKeyId}, which distrustedKeys names and no signed key statement links to a pinned trust anchor, before ${bound}, when a key the walk trusts retired it: the distrust entry accounts for it. Not verified, and not a failure.`);
      }
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_SIGNING_KEY_UNANCHORED',
        `Key ${entry.signingKeyId} is not linked by any signed key statement to a pinned trust anchor.`,
      );
    }
  }
  // A key linked to a pin only through a statement this host could not check.
  // The checks that need no computation (the registry's own consistency, the
  // window, the signature's shape) still run first, so a failure they find is
  // named whatever this host can compute; only an entry that passes them reads
  // as could-not-compute.
  const undecided = key.trust === 'undecided'
    ? () => fail(
      scopeId,
      expectedPosition,
      'CHAIN_UNSUPPORTED_ALGORITHM',
      `Key ${entry.signingKeyId} is linked to a pinned anchor only through a key statement signed under an algorithm this host cannot compute, and ${describeUnsupportedAlgorithm(key.spkiBase64)}`,
      'unsupported',
    )
    : null;

  // Registry self-consistency: when the input surface declares an algorithm for
  // this key, it must agree with what the SPKI
  // key material commits to. A registry row that lies about its own key is the
  // signature of a mis-registered key (the pre-guard P-256 corruption shape) or
  // a rewritten registry, and nothing verified against it can be trusted.
  if (declaredAlgorithmLies(key)) {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_ALG_MISMATCH',
      `Key registry declares algorithm=${key.algorithm} for key ${entry.signingKeyId}, but the key material is ${(resolveKeyAlgorithm(key.spkiBase64) as { name: string }).name}.`,
    );
  }

  // Input-gated: temporal key-validity, whenever the key carries a window.
  // Compared at millisecond precision, the precision of an entry's write time,
  // truncating a microsecond window edge the way the Server does. The Server
  // times every entry, so an entry with no time the walk can read cannot be
  // placed inside the window, and fails closed rather than skipping it.
  if (typeof key.activatedAt === 'string' || typeof key.retiredAt === 'string' || typeof key.distrustCutoff === 'string') {
    optionalChecks.key_temporal = 'applied';
    // A window edge that is not RFC 3339 cannot place anything either, and
    // the check fails closed on it rather than skipping that edge.
    for (const [edge, value] of [['activatedAt', key.activatedAt], ['retiredAt', key.retiredAt], ['distrustCutoff', key.distrustCutoff]] as const) {
      if (typeof value === 'string' && !isInstant(value)) {
        return fail(
          scopeId,
          expectedPosition,
          'CHAIN_MALFORMED_ENTRY',
          `Key ${entry.signingKeyId}'s ${edge} ${JSON.stringify(value)} is not an RFC 3339 instant, so the entry cannot be placed inside its window.`,
        );
      }
    }
    if (!isInstant(entry.createdAt)) {
      return fail(
        scopeId,
        expectedPosition,
        'CHAIN_MALFORMED_ENTRY',
        `Entry has no parseable createdAt, so it cannot be placed inside key ${entry.signingKeyId}'s window.`,
      );
    }
    const temporal = temporalKeyFailure(entry.createdAt, key);
    if (temporal) {
      // Past the instant the auditor's distrust entry gives, and before a key
      // the walk trusts retired the key: accounted for, never verified. The
      // signature below still has to verify.
      const span = key.distrustSpan;
      const written = rfc3339Ms(entry.createdAt);
      if (temporal.code === 'CHAIN_KEY_EXPIRED' && span !== undefined && span.cutoff !== null && span.retiredAt !== null
        && written >= instantMs(span.cutoff) && written < instantMs(span.retiredAt)) {
        accountedPastCutoff = `Entry written ${entry.createdAt} is signed by key ${entry.signingKeyId} at or after ${span.cutoff}, the instant distrustedKeys gives for it, and before ${span.retiredAt}, when a key the walk trusts retired it: the distrust entry accounts for it. Not verified, and not a failure.`;
      } else {
        return fail(scopeId, expectedPosition, temporal.code, temporal.detail);
      }
    }
  }

  // The batched cadence: the marker in the protected header says the entry is
  // signed through a batch head. An entry without the marker is held to its
  // own signature below, where an empty one fails CHAIN_SIGNATURE_INVALID.
  if (undecided !== null && isBatchedProtectedHeader(parts.protectedBstr)) return undecided();
  if (isBatchedProtectedHeader(parts.protectedBstr)) {
    const judged = judgeBatchedEntry(entry, expectedPosition, parts, key, batchContext);
    if (judged.state === 'failed') return judged.result;
    if (judged.state === 'pending') return { scopeId, position: expectedPosition, valid: true, signature: 'pending', batched: true };
    if (accountedPastCutoff !== null) return accountedResult(scopeId, expectedPosition, accountedPastCutoff);
    if (judged.state === 'accounted') {
      return accountedResult(scopeId, expectedPosition, `Entry written ${entry.createdAt ?? ''} under key ${entry.signingKeyId} is covered by a batch head the distrust entry accounts for: ${judged.detail} Not verified, and not a failure.`);
    }
    return { scopeId, position: expectedPosition, valid: true, signature: 'ok', keySource: judged.keySource ?? key.source, batched: true };
  }

  const outcome = verifyCoseSign1(envelopeBytes, key.spkiBase64);
  // Under an undecided key only a failure that needed no computation stands
  // on its own (a malformed envelope, the all-zero sentinel, a wrong length,
  // a header alg the key cannot produce); anything else, a signature a rerun
  // assumes included, is the could-not-compute reading.
  if (undecided !== null && outcome !== 'unsigned' && outcome !== 'alg-mismatch' && outcome !== 'invalid') return undecided();
  if (outcome === 'unsigned') {
    // An all-zero signature slot on an entry that CLAIMS a signing key. The
    // Server writes a key id only beside a signature it made with that key,
    // and fails this shape `signature_invalid`, so it is a forged or wiped
    // signature, never an unsigned entry. (A genuinely unsigned entry carries
    // a null signingKeyId and is graded above.)
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_SIGNATURE_INVALID',
      `Entry claims signingKeyId=${entry.signingKeyId} but carries an all-zero signature.`,
      'invalid',
    );
  }
  if (outcome === 'ok') {
    if (accountedPastCutoff !== null) return accountedResult(scopeId, expectedPosition, accountedPastCutoff);
    return { scopeId, position: expectedPosition, valid: true, signature: 'ok', keySource: key.source };
  }
  if (outcome === 'alg-mismatch') {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_ALG_MISMATCH',
      `Protected-header alg (label 1) is absent or is not an algorithm key ${entry.signingKeyId} can produce. Tamper class: a rewritten alg must read as forgery, never as an upgrade notice.`,
      'invalid',
    );
  }
  if (outcome === 'unsupported-key-algorithm') {
    return fail(
      scopeId,
      expectedPosition,
      'CHAIN_UNSUPPORTED_ALGORITHM',
      `Key ${entry.signingKeyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}`,
      'unsupported',
    );
  }
  return fail(
    scopeId,
    expectedPosition,
    'CHAIN_SIGNATURE_INVALID',
    `COSE_Sign1 signature did not verify against key ${entry.signingKeyId}.`,
    outcome === 'decode-fail' ? 'decode-fail' : 'invalid',
  );
}

type BatchedEntryJudgement =
  | { state: 'ok'; keySource?: KeySource }
  | { state: 'accounted'; detail: string }
  | { state: 'pending' }
  | { state: 'failed'; result: ChainEntryResult };

/**
 * Judge an entry that carries the batch marker: its envelope (the writer's
 * `alg`, an empty signature), then its inclusion proof and the head it names.
 * The caller has already resolved, anchored and placed the entry's own key.
 */
function judgeBatchedEntry(
  entry: NormalizedEntry,
  position: number,
  parts: { protectedBstr: Uint8Array; signature: Uint8Array },
  key: VerificationKey,
  context: BatchContext,
): BatchedEntryJudgement {
  const { scopeId } = entry;
  const failed = (code: FailureCode, detail: string, state?: SignatureOutcome['state']): BatchedEntryJudgement =>
    ({ state: 'failed', result: fail(scopeId, position, code, detail, state) });
  // Nothing is computed under the entry's own key here (its head is), so a
  // key this host refused to load reads as the algorithm its bytes declare.
  const keyAlg = resolveKeyAlgorithmOrHostRefused(key.spkiBase64);
  if (typeof keyAlg !== 'object') {
    return keyAlg === 'unrecognized'
      ? failed('CHAIN_UNSUPPORTED_ALGORITHM', `Key ${entry.signingKeyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}`, 'unsupported')
      : failed('CHAIN_SIGNATURE_INVALID', `Key ${entry.signingKeyId} is not a public key, so nothing can be read under it.`, 'invalid');
  }
  const headerAlg = extractHeaderAlg(parts.protectedBstr);
  if (headerAlg === null || !keyAlg.coseAlgs.includes(headerAlg)) {
    return failed('CHAIN_ALG_MISMATCH', `Protected-header alg (label 1) is absent or is not an algorithm key ${entry.signingKeyId} can produce. Tamper class: a rewritten alg must read as forgery, never as an upgrade notice.`, 'invalid');
  }
  if (parts.signature.length !== 0) {
    return failed('CHAIN_SIGNATURE_INVALID', `Entry carries the batch marker and a signature of ${parts.signature.length} bytes; a batched entry's signature is empty.`, 'invalid');
  }
  const proof = entry.batch;
  if (proof === undefined || proof === null) {
    const pendingSince = entry.batchPendingSince !== undefined ? entry.batchPendingSince : context.pendingSince;
    if (pendingSince !== null && isInstant(entry.createdAt) && rfc3339Ms(entry.createdAt) >= instantMs(pendingSince)) {
      return { state: 'pending' };
    }
    return failed('BATCH_UNATTESTED', pendingSince === null
      ? 'Entry carries the batch marker and no inclusion proof, and nothing dates when this artifact was cut, so it cannot be read as still waiting for its batch head.'
      : `Entry carries the batch marker and no inclusion proof, and was written ${entry.createdAt ?? '(no createdAt)'}, before ${pendingSince}: longer before the artifact was cut than an entry waits for its batch head.`);
  }
  if (typeof proof !== 'object' || typeof proof.batchId !== 'string') {
    return failed('BATCH_LEAF_MISMATCH', 'The entry\'s batch proof is not { batchId, leafIndex, treeSize, auditPath }.');
  }
  const head = context.heads.get(proof.batchId.toLowerCase());
  if (head === undefined) {
    return failed('BATCH_HEAD_INVALID', `Entry names batch head ${proof.batchId}, which the artifact does not carry.`);
  }
  if (head.state === 'unsupported') return failed('CHAIN_UNSUPPORTED_ALGORITHM', head.detail, 'unsupported');
  if (head.state === 'invalid') return failed('BATCH_HEAD_INVALID', head.detail);
  const wrong = checkBatchProof(entry.batchChainKey ?? scopeId, position, entry.payloadHash, proof, head);
  if (wrong !== null) return failed('BATCH_LEAF_MISMATCH', wrong);
  return head.state === 'accounted' ? { state: 'accounted', detail: head.detail } : { state: 'ok', keySource: head.keySource };
}

function checkOidcActor(
  oidc: NonNullable<NormalizedEntry['oidcActor']>,
  payloadBstr: Uint8Array,
  scopeId: string,
  position: number,
): ChainEntryResult | null {
  const rowIss = oidc.iss ?? null;
  const rowSub = oidc.sub ?? null;
  const { synthesized } = oidc;

  // synthesized=true (or legacy undefined with populated columns): the row
  // columns MUST equal the identity signed in predicate.on_behalf_of.oidc.
  if (synthesized === true || (synthesized === undefined && (rowIss !== null || rowSub !== null))) {
    const obo = extractOnBehalfOfClaim(payloadBstr);
    if (synthesized === true && !isActorOnBehalfOf(obo)) {
      return fail(
        scopeId,
        position,
        'CHAIN_OIDC_ACTOR_MISMATCH',
        obo === null
          ? 'actor_oidc_synthesized=true but the entry signs no predicate.on_behalf_of.'
          : 'actor_oidc_synthesized=true but the signed predicate.on_behalf_of is a caller\'s assertion or a delegation, not the actor\'s own identity.',
      );
    }
    const signedOidc =
      obo !== null && typeof obo['oidc'] === 'object' && obo['oidc'] !== null
        ? (obo['oidc'] as Record<string, unknown>)
        : null;
    const signedIss =
      signedOidc !== null && typeof signedOidc['iss'] === 'string' ? signedOidc['iss'] : null;
    const signedSub =
      signedOidc !== null && typeof signedOidc['sub'] === 'string' ? signedOidc['sub'] : null;
    if (rowIss !== signedIss || rowSub !== signedSub) {
      return fail(
        scopeId,
        position,
        'CHAIN_OIDC_ACTOR_MISMATCH',
        `Row actor OIDC iss/sub (${rowIss ?? 'null'}/${rowSub ?? 'null'}) diverges from signed predicate.on_behalf_of.oidc (${signedIss ?? 'null'}/${signedSub ?? 'null'}).`,
      );
    }
    return null;
  }

  // synthesized=false: the Server leaves the columns null. Any populated
  // state means the row was altered outside the Server.
  if (synthesized === false && (rowIss !== null || rowSub !== null)) {
    return fail(
      scopeId,
      position,
      'CHAIN_OIDC_ACTOR_MISMATCH',
      `actor_oidc_synthesized=false but iss/sub populated (${rowIss ?? 'null'}/${rowSub ?? 'null'}).`,
    );
  }
  // The flag is held to the signed bytes too, so clearing it together with
  // the pair does not pass.
  if (synthesized === false && isActorOnBehalfOf(extractOnBehalfOfClaim(payloadBstr))) {
    return fail(
      scopeId,
      position,
      'CHAIN_OIDC_ACTOR_MISMATCH',
      'actor_oidc_synthesized=false but the signed predicate.on_behalf_of is the actor\'s own identity (not asserted, no delegation binding).',
    );
  }
  return null;
}

/**
 * Whether a signed `on_behalf_of` is the actor's own identity, the one shape
 * the Server writes with `actor_oidc_synthesized` set. A caller's assertion
 * carries `provenance: 'asserted'` and a validated delegation carries its
 * `binding`.
 */
function isActorOnBehalfOf(obo: Record<string, unknown> | null): boolean {
  return obo !== null && obo['provenance'] !== 'asserted' && obo['binding'] === undefined;
}

/**
 * Temporal key-validity, split by direction. A key not yet active reports
 * `CHAIN_KEY_NOT_YET_ACTIVE` and a retired key reports `CHAIN_KEY_EXPIRED`, so a
 * consumer branching on the code does not read clock skew or backdating as
 * rotation or retention. Those are different investigations, and the
 * activation side is the security-relevant one.
 */
function temporalKeyFailure(
  createdAt: string,
  key: VerificationKey,
  what = 'Entry',
): { code: 'CHAIN_KEY_NOT_YET_ACTIVE' | 'CHAIN_KEY_EXPIRED'; detail: string } | null {
  const written = rfc3339Ms(createdAt);
  if (Number.isNaN(written)) return null;
  if (typeof key.activatedAt === 'string' && key.activatedAt) {
    const activated = instantMs(key.activatedAt);
    if (!Number.isNaN(activated) && written < activated) {
      return {
        code: 'CHAIN_KEY_NOT_YET_ACTIVE',
        detail: `${what} written ${createdAt} predates key ${key.keyId} activation ${key.activatedAt}.`,
      };
    }
  }
  if (typeof key.distrustCutoff === 'string' && key.distrustCutoff) {
    const cutoff = instantMs(key.distrustCutoff);
    if (!Number.isNaN(cutoff) && written > cutoff) {
      return {
        code: 'CHAIN_KEY_EXPIRED',
        detail: `${what} written ${createdAt} postdates ${key.distrustCutoff}, the instant distrustedKeys (VAULT_DISTRUSTED_KEYS on the Server) gives for key ${key.keyId}; the key was not retired then.`,
      };
    }
  }
  if (typeof key.retiredAt === 'string' && key.retiredAt) {
    const retired = instantMs(key.retiredAt);
    if (!Number.isNaN(retired) && written > retired) {
      return {
        code: 'CHAIN_KEY_EXPIRED',
        detail: `${what} written ${createdAt} postdates key ${key.keyId} retirement ${key.retiredAt}.`,
      };
    }
  }
  return null;
}

/**
 * Where a signed artifact other than a chain entry falls against the window
 * of the key that signed it. `inside`: the key's window covers its write time,
 * or the key carries no window. `accounted`: it was written at or after the
 * instant `distrustedKeys` gives for the key and before a key the walk trusts
 * retired it. `not-yet-active` and `expired`: outside the window. `unplaceable`:
 * the write time or a window edge is not an RFC 3339 instant, so the artifact
 * cannot be placed and the caller fails closed.
 */
export type KeyWindowPlacement =
  | { placement: 'inside' | 'accounted' }
  | { placement: 'not-yet-active' | 'expired' | 'unplaceable'; detail: string };

/**
 * Place a vault checkpoint, a read-log leaf or a read-log tree head in the
 * signed window of its key, by the time its row was written. The rule is the
 * one chain entries are held to (CHAIN_KEY_NOT_YET_ACTIVE, CHAIN_KEY_EXPIRED):
 * each edge is checked only when the key carries it, at millisecond
 * precision, and an artifact written exactly at the key's retirement is
 * inside. `what` names the artifact in the detail ("Checkpoint", "Leaf").
 *
 * The caller verifies the signature first: the Server reports a signature
 * that does not verify ahead of a window finding.
 */
export function placeInKeyWindow(key: VerificationKey, writtenAt: unknown, what: string): KeyWindowPlacement {
  if (typeof key.activatedAt !== 'string' && typeof key.retiredAt !== 'string' && typeof key.distrustCutoff !== 'string') {
    return { placement: 'inside' };
  }
  for (const [edge, value] of [['activatedAt', key.activatedAt], ['retiredAt', key.retiredAt], ['distrustCutoff', key.distrustCutoff]] as const) {
    if (typeof value === 'string' && !isInstant(value)) {
      return { placement: 'unplaceable', detail: `Key ${key.keyId}'s ${edge} ${JSON.stringify(value)} is not an RFC 3339 instant, so the ${what.toLowerCase()} cannot be placed inside its window.` };
    }
  }
  if (!isInstant(writtenAt)) {
    return { placement: 'unplaceable', detail: `${what} has no parseable write time, so it cannot be placed inside key ${key.keyId}'s window.` };
  }
  const temporal = temporalKeyFailure(writtenAt, key, what);
  if (temporal === null) return { placement: 'inside' };
  const span = key.distrustSpan;
  const written = rfc3339Ms(writtenAt);
  if (temporal.code === 'CHAIN_KEY_EXPIRED' && span !== undefined && span.cutoff !== null && span.retiredAt !== null
    && written >= instantMs(span.cutoff) && written < instantMs(span.retiredAt)) {
    return { placement: 'accounted' };
  }
  return { placement: temporal.code === 'CHAIN_KEY_EXPIRED' ? 'expired' : 'not-yet-active', detail: temporal.detail };
}

/**
 * Whether a `distrustedKeys` entry and the retirement a trusted key signed
 * account for an artifact signed under `key` and written at `writtenAt`: the
 * key is unanchored only because of the entry, or anchored and the artifact
 * written at or after the entry's instant, and in both cases the artifact was
 * written before that retirement. The same condition lists a chain entry as
 * CHAIN_SIGNED_BY_DISTRUSTED_KEY.
 *
 * Such an artifact is listed, never verified, and never evidence for or
 * against anything else. The caller still verifies its signature under the
 * key before setting it aside: anything else under the key's id is bytes
 * whoever writes to the database wrote.
 */
export function distrustAccounts(key: VerificationKey, writtenAt: unknown): boolean {
  if (key.trust === 'undecided' || declaredAlgorithmLies(key)) return false;
  if (key.trust === 'unanchored') {
    const bound = key.distrustSpan?.retiredAt ?? null;
    return bound !== null && isInstant(writtenAt) && rfc3339Ms(writtenAt) < instantMs(bound);
  }
  return placeInKeyWindow(key, writtenAt, 'Artifact').placement === 'accounted';
}

/** The cert key's algorithm this host refused, with why when that is known. */
function refusedAgentAlgorithm(spki: Parameters<typeof agentKeyAlgorithm>[0]): string {
  const name = agentKeyAlgorithm(spki)?.name;
  if (name === undefined) return 'the cert key\'s algorithm';
  const cause = hostRefusalCause(name);
  return cause === null ? name : `${name} (${cause})`;
}
