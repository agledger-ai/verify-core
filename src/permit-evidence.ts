/**
 * The evidence on one permit, read off its record audit export: who asked
 * for which exact action, who decided it and when, and every use, with the
 * checks that hold those entries to each other.
 *
 * The check names and their meaning are the Server's
 * (`GET /v1/records/{id}/permit-evidence`), computed here from the export
 * alone. Two of the Server's checks compare the chain with rows only its
 * database holds (the record row and the stored redemptions); they are listed
 * under `notChecked`.
 */

import { createHash } from 'node:crypto';
import { verifyAuditExport } from './audit-export.js';
import type { RecordAuditExportInput, VerifyExportOptions, VerifyExportResult } from './audit-export.js';
import { decodeSignedClaim } from './claim.js';
import { canonicalizeJson } from './federation-wire.js';
import type { Verdict as ExportVerdict } from './key-statements.js';
import { decodeCoseSign1, extractActorClaim } from './primitives.js';

/** The checks this module computes, in report order. */
export const PERMIT_EVIDENCE_CHECKS = [
  'chain_intact',
  'decider_is_separate',
  'action_digest_consistent',
  'redemptions_within_approval',
  'redemption_numbers_complete',
  'no_redemption_after_end',
] as const;
export type PermitEvidenceCheckName = (typeof PERMIT_EVIDENCE_CHECKS)[number];

/**
 * How far the Server host's clock, which dates an entry's signed time, may
 * run ahead of the database's, which judges the deadline. A signed time this
 * far past the deadline still reads as within it.
 */
export const REDEMPTION_MAX_LEAD_SECONDS = 30;

export interface PermitEvidenceCheck {
  name: PermitEvidenceCheckName;
  /** True only for `outcome: 'passed'`. */
  passed: boolean;
  /**
   * `failed`: the entries contradict the check. `not_established`, on
   * `chain_intact` alone: the chain is not refuted and not proven either,
   * because a pin was not met or this host could not compute a signature.
   */
  outcome: 'passed' | 'failed' | 'not_established';
  detail: string;
}

/**
 * What holds the export's last entry to the chain's last entry. A chain cut
 * from the end still verifies entry by entry, so without one of these a later
 * entry (a revocation, say) can be missing from the export unseen.
 */
export interface PermitEvidenceTail {
  /**
   * True when the caller gave `expectedEntryCount` and the export holds
   * exactly that many entries. A signed checkpoint does not pin the tail: it
   * shows the chain was at least that long when it was signed, and entries
   * written after it can be cut away under it.
   */
  pinned: boolean;
  by: 'expected_entry_count' | null;
  /** The position of the last entry the export holds. */
  lastPosition: number | null;
}

export interface PermitEvidenceNotChecked {
  name: 'record_matches_chain' | 'redemptions_match_chain' | 'registered_identities' | 'entry_times' | 'action_performed';
  detail: string;
}

/** Who wrote an entry, as its envelope signs it. */
export interface PermitEvidenceActor {
  keyId: string | null;
  role: string | null;
  ownerId: string | null;
  oidcIss: string | null;
  oidcSub: string | null;
  /** The party a validated delegation token said the call was for. */
  onBehalfOf: { iss: string; sub: string } | null;
}

export interface PermitEvidence {
  recordId: string;
  /**
   * The verdict on the export as a permit: `failed` when any check fails,
   * whatever the chain's own verdict, and the chain's verdict otherwise. Report
   * this one; `chain.verdict` speaks for the signatures and links alone.
   */
  verdict: ExportVerdict;
  /** True when the chain is valid and no check failed. */
  valid: boolean;
  /**
   * `inconsistent` when a check failed. `unproven` when none failed and the
   * chain under the entries is not established (`chain_intact` reads
   * `not_established`). `consistent` otherwise.
   */
  overall: 'consistent' | 'inconsistent' | 'unproven';
  /** The names of the checks that failed, in report order. */
  failedChecks: PermitEvidenceCheckName[];
  /**
   * The permit's display status, when the export establishes it: an entry
   * ended the permit (denied, revoked, expired; the status is that entry's),
   * or the tail is pinned and the last entry's status therefore stands. Null
   * otherwise.
   */
  status: string | null;
  /** The display status the last entry in this export sets, or null when no entry names one. With an unpinned tail a later entry is not ruled out. */
  lastEntryStatus: string | null;
  tail: PermitEvidenceTail;
  actionDigest: string | null;
  criteria: Record<string, unknown> | null;
  requestedBy: Record<string, unknown> | null;
  principalAgentId: string | null;
  request: { requestedAt: string | null; actor: PermitEvidenceActor; deadline: string | null } | null;
  decision: {
    outcome: 'approved' | 'denied' | 'none';
    decidedAt: string | null;
    actor: PermitEvidenceActor | null;
    statement: string | null;
    deadline: string | null;
    redemptionsAllowed: number | null;
  };
  redemptions: Array<{
    redemptionNumber: number | null;
    requestId: string | null;
    redeemedAt: string | null;
    redeemedByKeyId: string | null;
    chainPosition: number | null;
  }>;
  revocation: { revokedAt: string | null; actor: PermitEvidenceActor; reason: string | null } | null;
  expiry: { expiredAt: string | null; previousStatus: string | null } | null;
  checks: PermitEvidenceCheck[];
  notChecked: PermitEvidenceNotChecked[];
  /** The chain verification the checks rest on. */
  chain: VerifyExportResult;
}

type Entry = RecordAuditExportInput['entries'][number];
type Verdict = [passed: boolean, detail: string];
/** A caller-supplied count that the export meets pins the tail. Nothing in the export does: its counts are unsigned, and its checkpoint is a floor. */
function tailOf(entries: readonly Entry[], options: VerifyExportOptions): PermitEvidenceTail {
  const last = entries.at(-1);
  const lastPosition = last === undefined ? null : positionOf(last);
  return options.expectedEntryCount !== undefined && options.expectedEntryCount === entries.length
    ? { pinned: true, by: 'expected_entry_count', lastPosition }
    : { pinned: false, by: null, lastPosition };
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const text = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const integer = (v: unknown): number | null => (Number.isSafeInteger(v) ? (v as number) : null);
const instantMs = (v: unknown): number | null => {
  const ms = typeof v === 'string' ? Date.parse(v) : Number.NaN;
  return Number.isNaN(ms) ? null : ms;
};
const count = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const at = (positions: readonly number[]): string => `${positions.length === 1 ? 'entry' : 'entries'} ${positions.join(', ')}`;
const positionOf = (e: Entry): number => e.chainPosition ?? e.position ?? 0;
const payloadOf = (e: Entry | undefined): Record<string, unknown> => (isRecord(e?.payload) ? e.payload : {});

/**
 * The JSON value `JSON.stringify` puts on the wire for `value`, or a
 * TypeError naming the member that JSON would send as something else: a
 * non-finite number or a function in an array (sent as `null`), a `Map` or
 * `Set` (sent as `{}`), a `BigInt` (not sent at all). An object with a
 * `toJSON` method, such as a `Date`, is read through it, and an `undefined`
 * member is dropped, as on the wire.
 */
function wireJson(value: unknown, path: string, inArray: boolean): unknown {
  const refuse = (what: string): never => {
    throw new TypeError(`actionDigest: ${path} is ${what}, which JSON does not carry as written. Give the value the create call sends.`);
  };
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : refuse(String(value));
  if (typeof value === 'bigint') return refuse('a BigInt');
  if (value === undefined || typeof value === 'function' || typeof value === 'symbol') {
    return inArray ? refuse(value === undefined ? 'undefined in an array' : `a ${typeof value} in an array`) : undefined;
  }
  // JSON writes a boxed primitive as the primitive.
  if (value instanceof Number || value instanceof String || value instanceof Boolean) return wireJson(value.valueOf(), path, inArray);
  const withToJson = value as { toJSON?: unknown };
  if (typeof withToJson.toJSON === 'function') return wireJson((withToJson.toJSON as () => unknown).call(value), path, inArray);
  if (value instanceof Map || value instanceof Set) return refuse(value instanceof Map ? 'a Map' : 'a Set');
  if (Array.isArray(value)) return value.map((v, i) => wireJson(v, `${path}[${i}]`, true));
  // No prototype, so a member named `__proto__` is kept as the member it is on the wire.
  const out = Object.create(null) as Record<string, unknown>;
  for (const [k, v] of Object.entries(value)) {
    const sent = wireJson(v, `${path}.${k}`, false);
    if (sent !== undefined) out[k] = sent;
  }
  return out;
}

/**
 * The action digest of a permit's `criteria`: SHA-256, lowercase hex, over
 * its RFC 8785 canonical form. Equal to the `actionDigest` the Server puts on
 * the permit, so it is the value to send to `POST /v1/records/{id}/redeem`
 * for the action about to be performed.
 *
 * The digest is taken over what `JSON.stringify(criteria)` sends, so a `Date`
 * hashes as its ISO string. A value JSON would send as something else (`NaN`,
 * `Infinity`, a `BigInt`, a `Map`, a `Set`) throws a TypeError naming it.
 */
export function actionDigest(criteria: Record<string, unknown>): string {
  if (!isRecord(criteria)) throw new TypeError('actionDigest: criteria must be a JSON object.');
  return createHash('sha256').update(canonicalizeJson(wireJson(criteria, 'criteria', false))).digest('hex');
}

function envelopeOf(entry: Entry): Uint8Array {
  const b64 = isRecord(entry.integrity) ? entry.integrity.coseSign1 : undefined;
  return typeof b64 === 'string' ? Buffer.from(b64, 'base64') : new Uint8Array(0);
}

/** The party a validated delegation names, when the entry was not written under the actor's own OIDC identity. */
function delegatedSubject(entry: Entry): { iss: string; sub: string } | null {
  const obo = decodeSignedClaim(envelopeOf(entry))?.predicate['on_behalf_of'];
  if (!isRecord(obo) || obo['validated'] !== true || !isRecord(obo['oidc'])) return null;
  const iss = text(obo['oidc']['iss']);
  const sub = text(obo['oidc']['sub']);
  return iss !== null && sub !== null && (entry.actorOidcIss ?? null) === null ? { iss, sub } : null;
}

function actorOf(entry: Entry): PermitEvidenceActor {
  const parts = decodeCoseSign1(envelopeOf(entry));
  const signed = parts === null ? null : extractActorClaim(parts.protectedBstr);
  return {
    keyId: signed?.key_id ?? entry.actorId ?? null,
    role: signed?.role ?? entry.actorRole ?? null,
    ownerId: signed?.owner_id ?? entry.actorOwnerId ?? null,
    oidcIss: entry.actorOidcIss ?? null,
    oidcSub: entry.actorOidcSub ?? null,
    onBehalfOf: delegatedSubject(entry),
  };
}

function signedAtSeconds(entry: Entry): number | null {
  return decodeSignedClaim(envelopeOf(entry))?.iat ?? null;
}

function readChain(entries: readonly Entry[]) {
  const first = (type: string): Entry | undefined => entries.find((e) => e.entryType === type);
  return {
    created: first('RECORD_CREATED'),
    approved: first('PERMIT_APPROVED'),
    denied: first('PERMIT_DENIED'),
    revoked: first('PERMIT_REVOKED'),
    expired: entries.find((e) => e.entryType === 'RECORD_STATE_CHANGE' && payloadOf(e)['newState'] === 'TIMED_OUT'),
    approvals: entries.filter((e) => e.entryType === 'PERMIT_APPROVED'),
    redeemed: entries.filter((e) => e.entryType === 'PERMIT_REDEEMED'),
  };
}
type PermitChain = ReturnType<typeof readChain>;

function chainIntact(chain: VerifyExportResult, total: number): Verdict {
  if (chain.valid) {
    return [true, `${count(total, 'entry', 'entries')} at consecutive positions, each linked to the hash of the one before it, and no signature on them fails.`];
  }
  const where = chain.brokenAt ? ` (\`${chain.brokenAt.code}\` at position ${chain.brokenAt.position})` : '';
  if (chain.verdict === 'unanchored') {
    return [false, `The trust anchor given reaches none of the keys that signed these entries${where}, so what they say here is not proven. Nothing fails without the pin.`];
  }
  if (chain.verdict === 'unverifiable') {
    return [false, `This host could not compute every signature on the chain${where}, so what its entries say here is not proven.`];
  }
  return [false, `The chain does not verify${where}, so what its entries say here is not proven.`];
}

type Identity = { iss: string; sub: string };
const sameIdentity = (a: Identity, b: Identity | null): boolean => b !== null && a.iss === b.iss && a.sub === b.sub;
const credentialIdentity = (e: Entry): Identity | null =>
  typeof e.actorOidcIss === 'string' && typeof e.actorOidcSub === 'string' ? { iss: e.actorOidcIss, sub: e.actorOidcSub } : null;

/** The approve call's own rule, over the identities the entries record. */
function deciderIsSeparate({ created, approved, denied }: PermitChain): Verdict {
  if (!approved) return [true, denied ? 'The permit was denied, which the party that asked may do too.' : 'No approval was given, so there is no approver to compare.'];
  const requester = isRecord(payloadOf(created)['requestedBy']) ? (payloadOf(created)['requestedBy'] as Record<string, unknown>) : null;
  const subject = text(requester?.['subject']);
  const issuer = text(requester?.['issuer']);
  const agentId = text(requester?.['agentId']);
  if (!created || subject === null) return [false, 'The chain does not say who asked, so the approver cannot be compared with them.'];
  const approver = actorOf(approved);
  const oidc = credentialIdentity(approved);
  if (approver.role === 'admin' && oidc === null) {
    return [false, 'The approval was made with an admin key, whose entry names no person to compare with the party that asked.'];
  }
  const approverId = approver.ownerId?.toLowerCase() ?? null;
  const identities = [oidc, approver.onBehalfOf].filter((id): id is Identity => id !== null);
  if (approverId === null && identities.length === 0) {
    return [false, 'The approval entry names no actor to compare with the party that asked.'];
  }
  const creatorId = text(payloadOf(created)['principalAgentId'])?.toLowerCase() ?? null;
  if ((creatorId !== null && creatorId === approverId) || identities.some((id) => sameIdentity(id, credentialIdentity(created)))) {
    return [false, 'The approval was made by the agent that created the permit, or by the identity its creation entry records.'];
  }
  const namesRequester = (id: Identity): boolean => subject === id.sub && (issuer === null || issuer === id.iss);
  // An agent is the requester by `agentId`, or by a `subject` that is its own agent id in any letter case.
  const isRequesterAgent = approverId !== null
    && (agentId?.toLowerCase() === approverId || (approver.role === 'agent' && subject.toLowerCase() === approverId));
  if (isRequesterAgent || identities.some(namesRequester)) {
    return [false, 'The approval was made by the party `requestedBy` names.'];
  }
  return [true, 'The approver is neither the creator nor the party `requestedBy` names, by every identity the entries record.'];
}

function actionDigestConsistent(entries: readonly Entry[], { created }: PermitChain): Verdict {
  const signed = payloadOf(created);
  const digest = text(signed['actionDigest']);
  const criteria = signed['criteria'];
  if (!created || digest === null || !isRecord(criteria) || actionDigest(criteria) !== digest) {
    return [false, 'The creation entry does not sign an `actionDigest` over `criteria` that hash to it.'];
  }
  const others = entries.filter((e) => e.entryType?.startsWith('PERMIT_'));
  const wrong = others.filter((e) => payloadOf(e)['actionDigest'] !== digest).map(positionOf);
  return wrong.length === 0
    ? [true, `The digest recomputed from \`criteria\` is the one on the creation entry and ${count(others.length, 'later permit entry', 'later permit entries')}.`]
    : [false, `Chain ${at(wrong)} name another action digest than the creation entry's.`];
}

function redemptionsWithinApproval({ approved, redeemed }: PermitChain): Verdict {
  if (redeemed.length === 0) return [true, 'The permit was never redeemed.'];
  if (!approved) return [false, `The chain holds no approval, and the permit has ${count(redeemed.length, 'redemption')}.`];
  const deadline = instantMs(payloadOf(approved)['deadline']);
  if (deadline === null) return [false, 'The approval entry names no deadline to hold the redemptions to.'];
  const early = redeemed.filter((e) => positionOf(e) < positionOf(approved)).map(positionOf);
  if (early.length > 0) return [false, `Chain ${at(early)} redeem the permit before entry ${positionOf(approved)} approved it.`];
  // The envelope's time is a whole second on the host's clock, so the deadline is taken up to one and the clock allowance added.
  const lastSecond = Math.ceil(deadline / 1000) + REDEMPTION_MAX_LEAD_SECONDS;
  const late = redeemed.filter((e) => (signedAtSeconds(e) ?? 0) > lastSecond).map(positionOf);
  const ended = new Date(deadline).toISOString();
  return late.length === 0
    ? [true, `${count(redeemed.length, 'redemption')} after the approval at entry ${positionOf(approved)} and within its deadline at ${ended}, by the time each envelope signs.`]
    : [false, `Chain ${at(late)}, by the time the envelope signs, came after the approval ended at ${ended}.`];
}

function redemptionNumbersComplete({ approved, redeemed }: PermitChain): Verdict {
  const numbers = redeemed.map((e) => integer(payloadOf(e)['redemptionNumber']));
  if (!numbers.every((n, i) => n === i + 1)) {
    return [false, `The chain's redemptions are numbered ${numbers.map((n) => n ?? '?').join(', ')}, not 1 to ${numbers.length} in order.`];
  }
  const requestIds = redeemed.map((e) => text(payloadOf(e)['requestId']));
  if (new Set(requestIds).size !== requestIds.length) return [false, 'Two redemptions carry the same `requestId`; each use has its own.'];
  const used = numbers.length;
  if (used === 0) return [true, 'There is no redemption to number.'];
  const allowed = approved ? integer(payloadOf(approved)['redemptionsAllowed']) : 0;
  if (allowed === null) return [false, 'The approval entry does not say how many redemptions it allowed.'];
  return used <= allowed
    ? [true, `Numbered 1 to ${used} with no gap or repeat, of ${allowed} allowed.`]
    : [false, `The permit has ${count(used, 'redemption')}, and its approval allowed ${allowed}.`];
}

const endOf = ({ denied, revoked, expired }: PermitChain): Entry | undefined =>
  [denied, revoked, expired].filter((e): e is Entry => e !== undefined).sort((a, b) => positionOf(a) - positionOf(b))[0];

function noRedemptionAfterEnd(read: PermitChain, tail: PermitEvidenceTail): Verdict {
  const { redeemed } = read;
  const end = endOf(read);
  if (!end) {
    return tail.pinned
      ? [true, 'The permit was not denied, revoked or expired.']
      : [true, 'This export holds no denial, revocation or expiry entry. Nothing pins its last entry, so a later entry is not ruled out: a checkpoint shows the chain was at least that long, not that it ends there. Verify with expectedEntryCount set to the number of entries the Server reports for this record.'];
  }
  const after = redeemed.filter((e) => positionOf(e) > positionOf(end)).map(positionOf);
  if (after.length > 0) return [false, `Chain ${at(after)} redeem the permit after entry ${positionOf(end)} ended it.`];
  // An ended permit stays ended: an approval written after the end is not one the Server gives.
  const approvedAfter = read.approvals.filter((e) => positionOf(e) > positionOf(end)).map(positionOf);
  return approvedAfter.length === 0
    ? [true, `Nothing was redeemed after chain entry ${positionOf(end)} ended the permit.`]
    : [false, `Chain ${at(approvedAfter)} approve the permit after entry ${positionOf(end)} ended it.`];
}

/** Whether a record audit export is a permit's: its creation entry signs an action digest, or it holds a permit entry. */
export function isPermitExport(exportData: RecordAuditExportInput): boolean {
  const entries = isRecord(exportData) && Array.isArray(exportData.entries) ? exportData.entries : [];
  return entries.some((e) => isRecord(e) && ((e.entryType === 'RECORD_CREATED' && typeof payloadOf(e)['actionDigest'] === 'string') || (typeof e.entryType === 'string' && e.entryType.startsWith('PERMIT_'))));
}

/**
 * Read a permit's evidence off its record audit export
 * (`GET /v1/records/{id}/audit-export`) and run the checks. Returns null for
 * an export that is not a permit's. `options` are `verifyAuditExport`'s: the
 * chain is verified with them and `chain_intact` reports the result, so pass
 * `trustAnchors` and keys here as for any export.
 */
export function verifyPermitEvidence(exportData: RecordAuditExportInput, options: VerifyExportOptions = {}): PermitEvidence | null {
  const chain = verifyAuditExport(exportData, options);
  if (!isPermitExport(exportData)) return null;
  const entries = [...exportData.entries].filter(isRecord).sort((a, b) => positionOf(a) - positionOf(b));
  const read = readChain(entries);
  const { created, approved, denied, revoked, expired, redeemed } = read;
  const signed = payloadOf(created);
  const decided = approved ?? denied;

  const tail = tailOf(entries, options);
  const verdicts: Record<PermitEvidenceCheckName, Verdict> = {
    chain_intact: chainIntact(chain, entries.length),
    decider_is_separate: deciderIsSeparate(read),
    action_digest_consistent: actionDigestConsistent(entries, read),
    redemptions_within_approval: redemptionsWithinApproval(read),
    redemption_numbers_complete: redemptionNumbersComplete(read),
    no_redemption_after_end: noRedemptionAfterEnd(read, tail),
  };
  const outcomeOf = (name: PermitEvidenceCheckName, passed: boolean): PermitEvidenceCheck['outcome'] =>
    passed ? 'passed' : name === 'chain_intact' && chain.verdict !== 'failed' ? 'not_established' : 'failed';
  const checks = PERMIT_EVIDENCE_CHECKS.map((name) => ({ name, passed: verdicts[name][0], outcome: outcomeOf(name, verdicts[name][0]), detail: verdicts[name][1] }));
  const failedChecks = checks.filter((c) => c.outcome === 'failed').map((c) => c.name);
  const statusOf = (e: Entry): string | null => text(payloadOf(e)['newStatus']) ?? text(payloadOf(e)['status']);
  const lastStatus = entries.map(statusOf).findLast((s) => s !== null) ?? null;
  const ended = endOf(read);
  const iso = (v: unknown): string | null => {
    const ms = instantMs(v);
    return ms === null ? null : new Date(ms).toISOString();
  };

  return {
    recordId: text(exportData.exportMetadata?.recordId) ?? text(created?.recordId) ?? '',
    verdict: failedChecks.length > 0 ? 'failed' : chain.verdict,
    valid: chain.valid && failedChecks.length === 0,
    overall: failedChecks.length > 0 ? 'inconsistent' : checks.every((c) => c.passed) ? 'consistent' : 'unproven',
    failedChecks,
    status: ended !== undefined ? statusOf(ended) ?? lastStatus : tail.pinned ? lastStatus : null,
    lastEntryStatus: lastStatus,
    tail,
    actionDigest: text(signed['actionDigest']),
    criteria: isRecord(signed['criteria']) ? signed['criteria'] : null,
    requestedBy: isRecord(signed['requestedBy']) ? signed['requestedBy'] : null,
    principalAgentId: text(signed['principalAgentId']),
    request: created ? { requestedAt: iso(created.createdAt), actor: actorOf(created), deadline: iso(signed['deadline']) } : null,
    decision: {
      outcome: approved ? 'approved' : denied ? 'denied' : 'none',
      decidedAt: iso(decided?.createdAt),
      actor: decided ? actorOf(decided) : null,
      statement: text(payloadOf(approved)['note'] ?? payloadOf(denied)['reason']),
      deadline: iso(payloadOf(approved)['deadline']),
      redemptionsAllowed: integer(payloadOf(approved)['redemptionsAllowed']),
    },
    redemptions: redeemed.map((e) => ({
      redemptionNumber: integer(payloadOf(e)['redemptionNumber']),
      requestId: text(payloadOf(e)['requestId']),
      redeemedAt: iso(e.createdAt),
      redeemedByKeyId: actorOf(e).keyId,
      chainPosition: positionOf(e),
    })),
    revocation: revoked ? { revokedAt: iso(revoked.createdAt), actor: actorOf(revoked), reason: text(payloadOf(revoked)['reason']) } : null,
    expiry: expired ? { expiredAt: iso(expired.createdAt), previousStatus: text(payloadOf(expired)['previousStatus']) } : null,
    checks,
    notChecked: [
      { name: 'record_matches_chain', detail: 'The record row is in the Server\'s database, not in the export; GET /v1/records/{id}/permit-evidence compares it with the chain.' },
      { name: 'redemptions_match_chain', detail: 'The stored redemption rows are in the Server\'s database, not in the export; GET /v1/records/{id}/permit-evidence compares them with the chain.' },
      ...(approved ? [{ name: 'registered_identities' as const, detail: 'The approve call also compared the identities registered on the agents involved, which the entries do not record.' }] : []),
      { name: 'entry_times', detail: 'The time shown for an entry is the database\'s stamp, which no signature covers. The envelope signs its own time, to the second, and the deadline check reads that one.' },
      { name: 'action_performed', detail: 'A redemption says the creator was cleared to act; whether the action was then performed is not in the ledger.' },
    ],
    chain,
  };
}
