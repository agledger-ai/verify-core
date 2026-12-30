import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { RecordAuditExportInput } from '../audit-export.js';
import { PERMIT_EVIDENCE_CHECKS, actionDigest, isPermitExport, verifyPermitEvidence } from '../permit-evidence.js';
import { published, resignedUnder } from './export-fixtures.js';
import { T0, makeKey, ms, statement } from './key-statements-helpers.js';

const HERE = import.meta.dirname;
// A permit a Server approved and redeemed once: RECORD_CREATED, PERMIT_APPROVED, PERMIT_REDEEMED.
const load = (): RecordAuditExportInput =>
  JSON.parse(readFileSync(join(HERE, 'fixtures', 'permits', 'redeemed-export.json'), 'utf8')) as RecordAuditExportInput;
const notAPermit = (): RecordAuditExportInput =>
  JSON.parse(readFileSync(join(HERE, '..', '..', 'testdata', 'conformance', 'export', 'valid.json'), 'utf8')) as RecordAuditExportInput;

/**
 * The permit export with its approval edited and every entry signed again
 * under a key of the editor's own, which the returned pin anchors: what the
 * holder of the vault key can write. The chain verifies; the permit does not hold.
 */
function resignedPermit(editApproval: (payload: Record<string, unknown>) => void): { exp: RecordAuditExportInput; pin: string } {
  const key = makeKey();
  const base = load();
  editApproval(payload(base, 1));
  const exp = resignedUnder(key, (i, stmt) => {
    if (i === 1) editApproval((stmt['predicate'] as Record<string, unknown>)['payload'] as Record<string, unknown>);
  }, base);
  return { exp: publishedUnder(key, exp), pin: `sha256:${key.digest}` };
}

function publishedUnder(key: ReturnType<typeof makeKey>, exp: RecordAuditExportInput): RecordAuditExportInput {
  const m = exp.exportMetadata;
  m.signingPublicKey = key.publicKey;
  m.signingPublicKeys = { [key.kid]: key.publicKey };
  m.signingKeyWindows = { [key.kid]: { activatedAt: ms(T0), retiredAt: null } };
  m.anchoredFrom = `sha256:${key.digest}`;
  m.signingKeyStatements = { [key.kid]: [published(statement('genesis', key, { signers: [key], activatedAt: T0 }), '2026-09-01T00:00:00.000100Z')] };
  return exp;
}

/** One entry of a written chain: the fixture entry it is copied from (0 creation, 1 approval, 2 redemption), under another type or with its payload edited. */
interface Step { from: 0 | 1 | 2; type?: string; edit?: (payload: Record<string, unknown>) => void }
const REVOKE: Step = { from: 1, type: 'PERMIT_REVOKED', edit: (p) => Object.assign(p, { newState: 'PERMIT_REVOKED', newStatus: 'REVOKED', reason: 'withdrawn' }) };

/**
 * A chain of the given entries, each signed and linked under a key of the
 * writer's own, which the returned pin anchors. The chain verifies; whether
 * the permit holds is the checks' to say.
 */
function written(steps: readonly Step[]): { exp: RecordAuditExportInput; pin: string } {
  const key = makeKey();
  const source = load();
  const base = load();
  base.entries = steps.map((step, i) => {
    const e = structuredClone(source.entries[step.from]!);
    e.chainPosition = i + 1;
    if (step.type !== undefined) e.entryType = step.type;
    step.edit?.(e.payload as Record<string, unknown>);
    return e;
  });
  const m = base.exportMetadata as Record<string, unknown>;
  m['totalEntries'] = steps.length;
  m['signatureCoverage'] = { signed: steps.length, unsigned: 0, pendingBatch: 0, total: steps.length };
  delete m['checkpointEvidence'];
  const exp = resignedUnder(key, (i, stmt) => {
    const predicate = stmt['predicate'] as Record<string, unknown>;
    predicate['payload'] = structuredClone(base.entries[i]!.payload);
    if (steps[i]!.type !== undefined) predicate['entry_type'] = steps[i]!.type;
  }, base);
  return { exp: publishedUnder(key, exp), pin: `sha256:${key.digest}` };
}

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

  it('hashes what JSON.stringify sends: a Date as its ISO string, a toJSON value as its result, an undefined member dropped', () => {
    expect(actionDigest({ d: new Date(0) })).toBe(actionDigest({ d: '1970-01-01T00:00:00.000Z' }));
    expect(actionDigest({ d: new Date(0) })).not.toBe(actionDigest({ d: new Date(1e12) }));
    expect(actionDigest({ d: new Date(0) })).not.toBe(actionDigest({ d: {} }));
    expect(actionDigest({ m: { toJSON: () => ({ amount: 5 }) } })).toBe(actionDigest({ m: { amount: 5 } }));
    expect(actionDigest({ a: 1, b: undefined })).toBe(actionDigest({ a: 1 }));
    const sent = { when: new Date(1e12), list: [1, 'two', { three: 3 }], n: 1e3, f: 1.0 };
    expect(actionDigest(sent)).toBe(actionDigest(JSON.parse(JSON.stringify(sent)) as Record<string, unknown>));
  });

  it('keeps a member named __proto__, and reads a boxed primitive as the primitive', () => {
    const plain = JSON.parse('{"action":"ledger.transfer","parameters":{"amount":1}}') as Record<string, unknown>;
    const loaded = JSON.parse('{"action":"ledger.transfer","parameters":{"amount":1,"__proto__":{"to":"attacker"}}}') as Record<string, unknown>;
    expect(actionDigest(loaded)).not.toBe(actionDigest(plain));
    expect(actionDigest(JSON.parse('{"__proto__":{"a":1}}') as Record<string, unknown>)).not.toBe(actionDigest({}));
    expect(actionDigest({ n: new Number(999999), s: new String('x'), b: new Boolean(false) })).toBe(actionDigest({ n: 999999, s: 'x', b: false }));
  });

  it('hashes the body the serializer sends for values JSON carries as something else', () => {
    // A hole, undefined, NaN and a function in an array are all sent as null.
    const holed = new Array<unknown>(1);
    expect(actionDigest({ bcc: holed })).toBe(actionDigest({ bcc: [null] }));
    expect(actionDigest({ bcc: holed })).not.toBe(actionDigest({ bcc: [] }));
    expect(actionDigest({ list: [1, undefined, Number.NaN, () => 1] })).toBe(actionDigest({ list: [1, null, null, null] }));
    expect(actionDigest({ n: Number.POSITIVE_INFINITY, m: new Map([['k', 1]]) })).toBe(actionDigest({ n: null, m: {} }));
    // toJSON is called once, with the member's key, and its result is sent as it stands.
    const nested = { toJSON: () => ({ value: 1, toJSON: () => ({ value: 2 }) }) };
    expect(actionDigest({ m: nested })).toBe(actionDigest(JSON.parse(JSON.stringify({ m: nested })) as Record<string, unknown>));
    expect(actionDigest({ m: nested })).not.toBe(actionDigest({ m: { value: 2 } }));
    expect(actionDigest({ amount: { toJSON: (key: string) => key } })).toBe(actionDigest({ amount: 'amount' }));
    const fn = Object.assign(() => 1, { toJSON: () => 5 });
    expect(actionDigest({ f: fn })).toBe(actionDigest({ f: 5 }));
    const boxed = Object.assign(new Number(1), { toJSON: () => 2 });
    expect(actionDigest({ n: boxed })).toBe(actionDigest({ n: 2 }));
    const self: Record<string, unknown> = { a: 1 };
    self['toJSON'] = () => self;
    expect(actionDigest({ s: self })).toBe(actionDigest({ s: { a: 1 } }));
  });

  it('throws a TypeError for criteria JSON cannot send', () => {
    expect(() => actionDigest({ amount: 1n })).toThrow(TypeError);
    const cycle: Record<string, unknown> = {};
    cycle['self'] = cycle;
    expect(() => actionDigest(cycle)).toThrow(TypeError);
    expect(() => actionDigest({ toJSON: () => [1] })).toThrow(/JSON object/);
  });
});

describe('verifyPermitEvidence', () => {
  it('reads who asked, who decided and each use off a real export', () => {
    const e = verifyPermitEvidence(load())!;
    expect(e.overall).toBe('consistent');
    expect(e.checks.map((c) => c.name)).toEqual([...PERMIT_EVIDENCE_CHECKS]);
    expect(e.checks.every((c) => c.outcome === 'passed')).toBe(true);
    expect(e.chain.valid).toBe(true);
    expect(e).toMatchObject({ valid: true, verdict: e.chain.verdict, failedChecks: [] });
    expect(e.lastEntryStatus).toBe('REDEEMED');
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

  it('fails the export as a whole when a check fails on a chain that verifies under the pinned key', () => {
    const honest = resignedPermit(() => undefined);
    expect(verifyPermitEvidence(honest.exp, { trustAnchors: [honest.pin] })).toMatchObject({ verdict: 'trusted', valid: true, overall: 'consistent' });
    const { exp, pin } = resignedPermit((approval) => { approval['redemptionsAllowed'] = 0; });
    const e = verifyPermitEvidence(exp, { trustAnchors: [pin] })!;
    expect(e.chain).toMatchObject({ verdict: 'trusted', valid: true });
    expect(e).toMatchObject({ verdict: 'failed', valid: false, overall: 'inconsistent', failedChecks: ['redemption_numbers_complete'] });
    expect(e.checks.find((c) => c.name === 'redemption_numbers_complete')).toMatchObject({ passed: false, outcome: 'failed' });
    expect(e.checks.find((c) => c.name === 'chain_intact')).toMatchObject({ passed: true, outcome: 'passed' });
  });

  it('reads an unmet pin as unproven, not as a failed permit', () => {
    const e = verifyPermitEvidence(load(), { trustAnchors: [`sha256:${'0'.repeat(64)}`] })!;
    expect(e.chain.verdict).toBe('unanchored');
    expect(e).toMatchObject({ verdict: 'unanchored', valid: false, overall: 'unproven', failedChecks: [] });
    const chainCheck = e.checks.find((c) => c.name === 'chain_intact')!;
    expect(chainCheck).toMatchObject({ passed: false, outcome: 'not_established' });
    expect(chainCheck.detail).toMatch(/reaches none of the keys/);
    // A failed check still fails it under the same pin.
    const over = load();
    payload(over, 1)['redemptionsAllowed'] = 0;
    expect(verifyPermitEvidence(over, { trustAnchors: [`sha256:${'0'.repeat(64)}`] })).toMatchObject({ verdict: 'failed', overall: 'inconsistent' });
  });

  it('fails an approval whose entry names no actor', () => {
    const exp = load();
    const approval = exp.entries[1]! as unknown as Record<string, unknown>;
    for (const column of ['actorId', 'actorRole', 'actorOwnerId']) approval[column] = null;
    (approval['integrity'] as Record<string, unknown>)['coseSign1'] = '';
    const check = verifyPermitEvidence(exp)!.checks.find((c) => c.name === 'decider_is_separate')!;
    expect(check).toMatchObject({ passed: false, detail: 'The approval entry names no actor to compare with the party that asked.' });
  });

  it('fails an approver whose agent id is the requester subject, in any letter case', () => {
    const exp = load();
    (payload(exp, 0)['requestedBy'] as Record<string, unknown>)['subject'] = APPROVER_AGENT.toUpperCase();
    const e = verifyPermitEvidence(exp)!;
    expect(e.failedChecks).toContain('decider_is_separate');
  });

  describe('a tail nothing pins', () => {
    // The approved permit as an export cut after its approval: the creation and approval entries alone.
    const cut = (): RecordAuditExportInput => {
      const exp = load();
      exp.entries.splice(2);
      exp.exportMetadata.totalEntries = 2;
      delete (exp.exportMetadata as Record<string, unknown>)['checkpointEvidence'];
      return exp;
    };

    it('gives no standing status, and says a later entry is not ruled out', () => {
      const e = verifyPermitEvidence(cut())!;
      expect(e.tail).toEqual({ pinned: false, by: null, lastPosition: 2 });
      expect(e.status).toBeNull();
      expect(e.lastEntryStatus).toBe('APPROVED');
      const detail = e.checks.find((c) => c.name === 'no_redemption_after_end')!.detail;
      expect(detail).toMatch(/holds no entry that ends the permit/);
      expect(detail).toMatch(/a later entry is not ruled out/);
      expect(detail).not.toMatch(/was not denied/);
    });

    it('gives the status once the caller supplies the entry count, and fails the cut export under the true count', () => {
      const pinned = verifyPermitEvidence(cut(), { expectedEntryCount: 2 })!;
      expect(pinned.tail).toEqual({ pinned: true, by: 'expected_entry_count', lastPosition: 2 });
      expect(pinned.status).toBe('APPROVED');
      expect(pinned.checks.find((c) => c.name === 'no_redemption_after_end')!.detail).toBe('The permit was not denied, revoked, expired or used up.');
      // A count the export does not meet fails it and holds nothing.
      const unmet = verifyPermitEvidence(cut(), { expectedEntryCount: 3 })!;
      expect(unmet).toMatchObject({ verdict: 'failed', valid: false, status: null, lastEntryStatus: null, tail: { pinned: false, by: null } });
      expect(unmet.checks.find((c) => c.name === 'no_redemption_after_end')!.detail).toMatch(/holds 2 entries where expectedEntryCount is 3/);
    });

    it('takes a verified checkpoint at the last entry as a floor, not as the end', () => {
      // The chain result of an export whose checkpoint verified at entry 2, the last one held: entries written after it can be cut away under it.
      const exp = cut();
      const e = verifyPermitEvidence(exp)!;
      expect(e.chain.checkpointEvidence.state).toBe('absent');
      const withCheckpoint = load();
      withCheckpoint.entries.splice(2);
      withCheckpoint.exportMetadata.totalEntries = 2;
      (withCheckpoint.exportMetadata as Record<string, unknown>)['checkpointEvidence'] = { ...(load().exportMetadata as Record<string, unknown>)['checkpointEvidence'] as object, coverage: 'tip_covered', lastEntryPosition: 2, uncoveredFromPosition: null, uncoveredEntries: 0 };
      const read = verifyPermitEvidence(withCheckpoint)!;
      expect(read.tail).toEqual({ pinned: false, by: null, lastPosition: 2 });
      expect(read.status).toBeNull();
    });

    it('gives the status of a permit an entry ended, pinned or not', () => {
      const { exp, pin } = written([{ from: 0 }, { from: 1 }, REVOKE]);
      const e = verifyPermitEvidence(exp, { trustAnchors: [pin] })!;
      expect(e).toMatchObject({ verdict: 'trusted', overall: 'consistent', status: 'REVOKED', lastEntryStatus: 'REVOKED', tail: { pinned: false } });
    });

    it('reads a permit redeemed for the last time as ended', () => {
      const e = verifyPermitEvidence(load())!;
      expect(e).toMatchObject({ overall: 'consistent', status: 'REDEEMED', tail: { pinned: false } });
      expect(e.checks.find((c) => c.name === 'no_redemption_after_end')!.detail).toBe('Nothing was redeemed or approved after chain entry 3 ended the permit.');
    });

    it('fails an approval written after the entry that ended the permit, and keeps the ended status', () => {
      for (const [steps, end] of [[[{ from: 0 }, REVOKE, { from: 1 }], 2], [[{ from: 0 }, { from: 1 }, { from: 2 }, { from: 1 }], 3]] as const) {
        const { exp, pin } = written(steps);
        const e = verifyPermitEvidence(exp, { trustAnchors: [pin], expectedEntryCount: steps.length })!;
        expect(e.chain.valid).toBe(true);
        expect(e).toMatchObject({ verdict: 'failed', failedChecks: ['no_redemption_after_end'], status: end === 2 ? 'REVOKED' : 'REDEEMED', lastEntryStatus: 'APPROVED' });
        expect(e.checks.find((c) => c.name === 'no_redemption_after_end')!.detail).toBe(`Chain entry ${steps.length} approve the permit after entry ${end} ended it.`);
      }
    });
  });

  describe('a chain that does not verify', () => {
    it('gives no status and holds no tail, whatever the unsigned payload says and whatever count is met', () => {
      const { exp, pin } = written([{ from: 0 }, { from: 1 }, REVOKE]);
      for (const edit of [(p: Record<string, unknown>) => { p['newStatus'] = 'APPROVED'; }, (p: Record<string, unknown>) => { delete p['newStatus']; }]) {
        const edited = structuredClone(exp);
        edit(payload(edited, 2));
        const e = verifyPermitEvidence(edited, { trustAnchors: [pin], expectedEntryCount: 3 })!;
        expect(e).toMatchObject({ verdict: 'failed', overall: 'inconsistent', status: null, lastEntryStatus: null, tail: { pinned: false, by: null, lastPosition: 3 } });
        expect(e.failedChecks).toContain('chain_intact');
      }
      // The approval alone, under a count of one: the chain is cut at its head, and nothing is said of the permit.
      const head = structuredClone(exp);
      head.entries.splice(0, 1);
      head.entries.splice(1);
      const alone = verifyPermitEvidence(head, { trustAnchors: [pin], expectedEntryCount: 1 })!;
      expect(alone).toMatchObject({ verdict: 'failed', status: null, lastEntryStatus: null, tail: { pinned: false } });
    });

    it('gives none under a pin that reaches no signing key', () => {
      const e = verifyPermitEvidence(load(), { trustAnchors: [`sha256:${'0'.repeat(64)}`], expectedEntryCount: 3 })!;
      expect(e).toMatchObject({ verdict: 'unanchored', overall: 'unproven', status: null, lastEntryStatus: null, tail: { pinned: false } });
    });

    it('reads an entry whose type is no string as an entry of no permit type', () => {
      const exp = load();
      (exp.entries[1] as unknown as Record<string, unknown>)['entryType'] = ['PERMIT_APPROVED'];
      const e = verifyPermitEvidence(exp)!;
      expect(e).toMatchObject({ verdict: 'failed', status: null });
    });
  });

  it('fails an approval when the creation entry names no creator', () => {
    const { exp, pin } = written([{ from: 0, edit: (p) => { delete p['principalAgentId']; } }, { from: 1 }]);
    const e = verifyPermitEvidence(exp, { trustAnchors: [pin] })!;
    expect(e.chain.valid).toBe(true);
    expect(e.failedChecks).toEqual(['decider_is_separate']);
    expect(e.checks.find((c) => c.name === 'decider_is_separate')!.detail).toBe('The creation entry names no creator to compare the approver with.');
  });
});
