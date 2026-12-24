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
  passed: boolean;
  detail: string;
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
  overall: 'consistent' | 'inconsistent';
  /** The Server's display status the last entry sets, or null when no entry names one. */
  status: string | null;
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
 * The action digest of a permit's `criteria`: SHA-256, lowercase hex, over
 * its RFC 8785 canonical form. Equal to the `actionDigest` the Server puts on
 * the permit, so it is the value to send to `POST /v1/records/{id}/redeem`
 * for the action about to be performed.
 */
export function actionDigest(criteria: Record<string, unknown>): string {
  if (!isRecord(criteria)) throw new TypeError('actionDigest: criteria must be a JSON object.');
  return createHash('sha256').update(canonicalizeJson(criteria)).digest('hex');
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
    redeemed: entries.filter((e) => e.entryType === 'PERMIT_REDEEMED'),
  };
}
type PermitChain = ReturnType<typeof readChain>;

function chainIntact(chain: VerifyExportResult, total: number): Verdict {
  if (chain.valid) {
    return [true, `${count(total, 'entry', 'entries')} at consecutive positions, each linked to the hash of the one before it, and no signature on them fails.`];
  }
  const where = chain.brokenAt ? ` (\`${chain.brokenAt.code}\` at position ${chain.brokenAt.position})` : '';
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
  const creatorId = text(payloadOf(created)['principalAgentId'])?.toLowerCase() ?? null;
  if ((creatorId !== null && creatorId === approverId) || identities.some((id) => sameIdentity(id, credentialIdentity(created)))) {
    return [false, 'The approval was made by the agent that created the permit, or by the identity its creation entry records.'];
  }
  const namesRequester = (id: Identity): boolean => subject === id.sub && (issuer === null || issuer === id.iss);
  if ((agentId !== null && agentId.toLowerCase() === approverId) || identities.some(namesRequester)) {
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

function noRedemptionAfterEnd({ denied, revoked, expired, redeemed }: PermitChain): Verdict {
  const end = [denied, revoked, expired].filter((e): e is Entry => e !== undefined).sort((a, b) => positionOf(a) - positionOf(b))[0];
  if (!end) return [true, 'The permit was not denied, revoked or expired.'];
  const after = redeemed.filter((e) => positionOf(e) > positionOf(end)).map(positionOf);
  return after.length === 0
    ? [true, `Nothing was redeemed after chain entry ${positionOf(end)} ended the permit.`]
    : [false, `Chain ${at(after)} redeem the permit after entry ${positionOf(end)} ended it.`];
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

  const verdicts: Record<PermitEvidenceCheckName, Verdict> = {
    chain_intact: chainIntact(chain, entries.length),
    decider_is_separate: deciderIsSeparate(read),
    action_digest_consistent: actionDigestConsistent(entries, read),
    redemptions_within_approval: redemptionsWithinApproval(read),
    redemption_numbers_complete: redemptionNumbersComplete(read),
    no_redemption_after_end: noRedemptionAfterEnd(read),
  };
  const checks = PERMIT_EVIDENCE_CHECKS.map((name) => ({ name, passed: verdicts[name][0], detail: verdicts[name][1] }));
  const lastStatus = entries.map((e) => text(payloadOf(e)['newStatus']) ?? text(payloadOf(e)['status'])).findLast((s) => s !== null) ?? null;
  const iso = (v: unknown): string | null => {
    const ms = instantMs(v);
    return ms === null ? null : new Date(ms).toISOString();
  };

  return {
    recordId: text(exportData.exportMetadata?.recordId) ?? text(created?.recordId) ?? '',
    overall: checks.every((c) => c.passed) ? 'consistent' : 'inconsistent',
    status: lastStatus,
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
