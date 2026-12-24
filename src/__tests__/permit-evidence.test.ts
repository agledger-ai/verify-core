import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { RecordAuditExportInput } from '../audit-export.js';
import { PERMIT_EVIDENCE_CHECKS, actionDigest, isPermitExport, verifyPermitEvidence } from '../permit-evidence.js';

const HERE = import.meta.dirname;
// A permit a Server approved and redeemed once: RECORD_CREATED, PERMIT_APPROVED, PERMIT_REDEEMED.
const load = (): RecordAuditExportInput =>
  JSON.parse(readFileSync(join(HERE, 'fixtures', 'permits', 'redeemed-export.json'), 'utf8')) as RecordAuditExportInput;
const notAPermit = (): RecordAuditExportInput =>
  JSON.parse(readFileSync(join(HERE, '..', '..', 'testdata', 'conformance', 'export', 'valid.json'), 'utf8')) as RecordAuditExportInput;

const APPROVER_AGENT = '01a2a98b-4447-7a71-bbdd-fce45d834e72';
const failed = (e: ReturnType<typeof verifyPermitEvidence>): string[] => e!.checks.filter((c) => !c.passed).map((c) => c.name);
const payload = (exp: RecordAuditExportInput, i: number): Record<string, unknown> => exp.entries[i]!.payload as Record<string, unknown>;

describe('actionDigest', () => {
  it('is the digest the Server put on the permit, whatever the key order', () => {
    const exp = load();
    const criteria = payload(exp, 0)['criteria'] as Record<string, unknown>;
    expect(actionDigest(criteria)).toBe('d3cf7dfb9452e16605ace3e6050dc4faf468d308b45cb36040decee28fb56537');
    expect(actionDigest(Object.fromEntries(Object.entries(criteria).reverse()))).toBe(payload(exp, 0)['actionDigest']);
    expect(() => actionDigest([] as unknown as Record<string, unknown>)).toThrow(TypeError);
  });
});

describe('verifyPermitEvidence', () => {
  it('reads who asked, who decided and each use off a real export', () => {
    const e = verifyPermitEvidence(load())!;
    expect(e.overall).toBe('consistent');
    expect(e.checks.map((c) => c.name)).toEqual([...PERMIT_EVIDENCE_CHECKS]);
    expect(e.chain.valid).toBe(true);
    expect(e.status).toBe('REDEEMED');
    expect(e.requestedBy).toEqual({ issuer: 'https://idp.example.com', subject: 'user:alice@example.com' });
    expect(e.decision).toMatchObject({ outcome: 'approved', statement: 'ok', redemptionsAllowed: 1 });
    expect(e.decision.actor).toMatchObject({ role: 'agent', ownerId: APPROVER_AGENT });
    expect(e.redemptions).toEqual([expect.objectContaining({ redemptionNumber: 1, requestId: 'r1', chainPosition: 3 })]);
    expect(e.notChecked.map((n) => n.name)).toContain('record_matches_chain');
  });

  it('answers null for an export that is not a permit\'s', () => {
    expect(isPermitExport(notAPermit())).toBe(false);
    expect(verifyPermitEvidence(notAPermit())).toBeNull();
  });

  it('fails a redemption with no approval before it', () => {
    const exp = load();
    exp.entries.splice(1, 1);
    expect(failed(verifyPermitEvidence(exp))).toContain('redemptions_within_approval');
    const swapped = load();
    [swapped.entries[1]!.chainPosition, swapped.entries[2]!.chainPosition] = [3, 2];
    expect(failed(verifyPermitEvidence(swapped))).toContain('redemptions_within_approval');
  });

  it('fails a redemption the envelope signs after the approval ended', () => {
    const exp = load();
    payload(exp, 1)['deadline'] = '2026-12-24T19:00:00.000Z';
    const e = verifyPermitEvidence(exp)!;
    expect(failed(e)).toContain('redemptions_within_approval');
    expect(e.checks.find((c) => c.name === 'redemptions_within_approval')!.detail).toMatch(/after the approval ended at 2026-12-24T19:00:00\.000Z/);
  });

  it('fails more redemptions than the approval allowed, a gap in their numbers, and a repeated requestId', () => {
    const over = load();
    payload(over, 1)['redemptionsAllowed'] = 0;
    expect(failed(verifyPermitEvidence(over))).toContain('redemption_numbers_complete');
    const gap = load();
    payload(gap, 2)['redemptionNumber'] = 2;
    expect(failed(verifyPermitEvidence(gap))).toContain('redemption_numbers_complete');
    const twice = load();
    payload(twice, 1)['redemptionsAllowed'] = 2;
    twice.entries.push({ ...twice.entries[2]!, chainPosition: 4, payload: { ...payload(twice, 2), redemptionNumber: 2 } });
    expect(failed(verifyPermitEvidence(twice))).toContain('redemption_numbers_complete');
  });

  it('fails an approver who is the creator or the party requestedBy names', () => {
    const creator = load();
    payload(creator, 0)['principalAgentId'] = APPROVER_AGENT;
    expect(failed(verifyPermitEvidence(creator))).toContain('decider_is_separate');
    const requester = load();
    (payload(requester, 0)['requestedBy'] as Record<string, unknown>)['agentId'] = APPROVER_AGENT.toUpperCase();
    expect(failed(verifyPermitEvidence(requester))).toContain('decider_is_separate');
    const person = load();
    person.entries[1]!.actorOidcIss = 'https://idp.example.com';
    person.entries[1]!.actorOidcSub = 'user:alice@example.com';
    expect(failed(verifyPermitEvidence(person))).toContain('decider_is_separate');
  });

  it('fails criteria that do not hash to the digest, and a later entry naming another digest', () => {
    const edited = load();
    (payload(edited, 0)['criteria'] as Record<string, unknown>)['target'] = 'order:4712';
    const e = verifyPermitEvidence(edited)!;
    expect(failed(e)).toEqual(expect.arrayContaining(['chain_intact', 'action_digest_consistent']));
    expect(e.overall).toBe('inconsistent');
    const other = load();
    payload(other, 2)['actionDigest'] = 'ab'.repeat(32);
    expect(failed(verifyPermitEvidence(other))).toContain('action_digest_consistent');
  });

  it('fails a redemption after the permit was revoked', () => {
    const exp = load();
    exp.entries.splice(2, 0, { ...exp.entries[1]!, chainPosition: 3, entryType: 'PERMIT_REVOKED', payload: { actionDigest: payload(exp, 0)['actionDigest'], reason: 'withdrawn' } });
    exp.entries[3]!.chainPosition = 4;
    const e = verifyPermitEvidence(exp)!;
    expect(failed(e)).toContain('no_redemption_after_end');
    expect(e.revocation?.reason).toBe('withdrawn');
  });
});
