import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  orgReadDocumentKind,
  READ_LOG_STAMP_SKEW_SECONDS,
  verifyOrgReadCheckpoint,
  verifyOrgReadLog,
  verifyOrgReadProof,
  type OrgReadCheckpointInput,
} from '../index.js';
import { suggestion } from '../failures.js';
import { T0, T1, makeKey, statement } from './key-statements-helpers.js';
import { CHECKPOINT_AT, agentReaderLeaf, checkpointUnder, keyDocument, leavesUnder, proofOf, rootOf, serverReadLog, testLog } from './read-log-fixtures.js';

describe('the read log a Server served', () => {
  const real = serverReadLog();
  const cp = real.checkpoints[0]!;

  it('a genuine tree head is trusted under the pin and unanchored without it', () => {
    const pinned = verifyOrgReadCheckpoint(cp, { publicKeys: real.keys, trustAnchors: [real.pin] });
    expect(pinned.verdict).toBe('trusted');
    expect(pinned.valid).toBe(true);
    expect(pinned.checkpoint).toMatchObject({ state: 'verified', treeSize: 2, orgId: cp.orgId, signingKeyId: cp.signingKeyId });
    expect(pinned.checkpoint.cosignature.state).toBe('absent');
    expect(pinned.keyTrust.status).toBe('walked');
    const bare = verifyOrgReadCheckpoint(cp, { publicKeys: real.keys });
    expect(bare.verdict).toBe('unanchored');
    expect(bare.valid).toBe(true);
    expect(bare.keyTrust.status).toBe('no_anchor');
  });

  it('a proof for each leaf, from its dump row or its listing row, is trusted under the pin', () => {
    for (const m of [0, 1]) {
      const proof = proofOf(real.entries.map((e) => e.leafHash), m);
      expect(proof.rootHash).toBe(cp.rootHash);
      for (const leaf of [real.dumpRows[m]!, real.entries[m]!, null]) {
        const r = verifyOrgReadProof(proof, cp, leaf, { publicKeys: real.keys, trustAnchors: [real.pin] });
        expect(r.verdict).toBe('trusted');
        expect(r.inclusion).toBe('included');
      }
      const fromRow = verifyOrgReadProof(proof, cp, real.dumpRows[m]!, { publicKeys: real.keys, trustAnchors: [real.pin] });
      expect(fromRow.leaf).toMatchObject({ source: 'envelope', signature: 'verified', fieldsBound: true });
      const fromEntry = verifyOrgReadProof(proof, cp, real.entries[m]!, { publicKeys: real.keys, trustAnchors: [real.pin] });
      expect(fromEntry.leaf).toMatchObject({ source: 'entry', signature: 'not_checked', fieldsBound: false });
    }
  });

  it('a walk of the listing recomputes the signed root from the leaf hashes', () => {
    const r = verifyOrgReadLog({ data: real.entries, total: 2, hasMore: false, nextCursor: null }, { checkpointing: {}, data: real.checkpoints }, { publicKeys: real.keys, trustAnchors: [real.pin] });
    expect(r.verdict).toBe('trusted');
    expect(r.checkpoints[0]).toMatchObject({ leaves: 'root_recomputed', state: 'verified' });
    expect(r.heldTo).toMatchObject({ by: 'signed_checkpoint', treeSize: 2, checkpointId: cp.id });
    expect(r.fieldsBound).toBe(false);
    const rows = verifyOrgReadLog(real.dumpRows, real.checkpoints, { publicKeys: real.keys, trustAnchors: [real.pin] });
    expect(rows.verdict).toBe('trusted');
    expect(rows.fieldsBound).toBe(true);
    expect(rows.leaves).toMatchObject({ held: 2, withEnvelope: 2, signed: 2, fromZero: true });
  });

  it('names each document by kind', () => {
    expect(orgReadDocumentKind(cp)).toBe('org-read-checkpoint');
    expect(orgReadDocumentKind({ ...cp, nextSteps: [] })).toBe('org-read-checkpoint');
    expect(orgReadDocumentKind({ checkpointing: {}, data: [cp], total: 1, hasMore: false, nextCursor: null })).toBe('org-read-checkpoints');
    expect(orgReadDocumentKind({ checkpointing: {}, data: [], total: 0, hasMore: false, nextCursor: null })).toBe('org-read-checkpoints');
    expect(orgReadDocumentKind(proofOf([real.entries[0]!.leafHash], 0))).toBe('org-read-proof');
    expect(orgReadDocumentKind({ data: real.entries, total: 2, hasMore: false, nextCursor: null })).toBe('org-read-entries');
    expect(orgReadDocumentKind(real.entries[0])).toBe('org-read-entry');
    expect(orgReadDocumentKind(real.dumpRows[0])).toBe('org-read-entry');
    expect(orgReadDocumentKind({ exportMetadata: {}, entries: [] })).toBeNull();
  });
});

describe('every frozen dump vector with a read log, walked as documents', () => {
  const manifest = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'server-3.0.0', 'manifest-dump.json'), 'utf8')) as { vectors: Array<{ file: string; expect: string; failureCode?: string; options?: { trustAnchors?: string[] } }> };
  const vectors = manifest.vectors.filter((v) => /^dump\/(valid|tenant-|valid-tenant-)/.test(v.file) && !/distrust|identity|history/.test(v.file));
  it.each(vectors.map((v) => [v.file, v] as const))('%s', (_name, v) => {
    const vector = v.file.slice('dump/'.length);
    let log: ReturnType<typeof serverReadLog>;
    try {
      log = serverReadLog(vector);
    } catch {
      return; // no read log in this vector
    }
    const r = verifyOrgReadLog(log.dumpRows, log.checkpoints, { publicKeys: log.keys, ...(v.options?.trustAnchors !== undefined ? { trustAnchors: v.options.trustAnchors } : {}) });
    // A vector that moves a row's time off the second its envelope signs
    // reads as the dump verifier reads it: the stamp is held to the signed iat
    // only within the clock skew, and the key window is placed at the stamp.
    if (v.expect === 'pass') {
      expect(r.findings).toEqual([]);
    } else if ((v.failureCode ?? '').startsWith('TENANT_')) {
      expect(r.findings.map((f) => f.code)).toContain(v.failureCode);
    }
  });
});

describe('a tree head', () => {
  it('fails when its root, size or signature is altered, or its key is wrong', () => {
    const t = testLog();
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    expect(verifyOrgReadCheckpoint(t.checkpoint, opts).verdict).toBe('trusted');
    const root = verifyOrgReadCheckpoint({ ...t.checkpoint, rootHash: '00'.repeat(32) }, opts);
    expect(root.verdict).toBe('failed');
    expect(root.brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    expect(root.brokenAt?.detail).toContain('chain_tip_hash');
    const size = verifyOrgReadCheckpoint({ ...t.checkpoint, treeSize: 4 }, opts);
    expect(size.brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    expect(size.brokenAt?.treeSize).toBe(4);
    const bytes = Buffer.from(t.checkpoint.coseSign1Base64, 'base64');
    bytes[bytes.length - 1] ^= 0x01;
    const sig = verifyOrgReadCheckpoint({ ...t.checkpoint, coseSign1Base64: bytes.toString('base64') }, opts);
    expect(sig.brokenAt?.code).toBe('TENANT_CHECKPOINT_SIGNATURE_INVALID');
    // Signed by another key under this key's id: the signature does not verify under the key given.
    const other = makeKey();
    const wrong = checkpointUnder(other, { treeSize: t.checkpoint.treeSize, rootHash: t.checkpoint.rootHash, kid: t.key.kid });
    expect(verifyOrgReadCheckpoint(wrong, opts).brokenAt?.code).toBe('TENANT_CHECKPOINT_SIGNATURE_INVALID');
    // A key the pin does not reach.
    const unreached = checkpointUnder(other, { treeSize: t.checkpoint.treeSize, rootHash: t.checkpoint.rootHash });
    const otherDoc = keyDocument([{ key: other, activatedAt: T0, statements: [statement('genesis', other, { signers: [other], activatedAt: T0 })] }]);
    const both = { data: [...t.keys.data, ...otherDoc.data] };
    expect(verifyOrgReadCheckpoint(unreached, { publicKeys: both, trustAnchors: [t.pin] }).brokenAt?.code).toBe('TENANT_CHECKPOINT_KEY_UNANCHORED');
    // A key nobody gave.
    expect(verifyOrgReadCheckpoint(unreached, opts).brokenAt?.code).toBe('CHAIN_SIGNATURE_MISSING_KEY');
  });

  it('fails a field served beside the envelope that it does not sign', () => {
    const t = testLog();
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    for (const edit of [{ orgId: '00000000-0000-0000-0000-000000000001' }, { logId: 'another-log' }, { checkpointAt: '2026-12-01T00:00:00.000Z' }, { signingKeyId: null }]) {
      const r = verifyOrgReadCheckpoint({ ...t.checkpoint, ...edit } as OrgReadCheckpointInput, opts);
      expect(r.brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    }
  });

  it('holds checkpointAt to be no more than the clock skew before the signed iat, and takes one written seconds after it', () => {
    const t = testLog();
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const at = (seconds: number): string => new Date(Date.parse(t.checkpoint.checkpointAt) + seconds * 1000).toISOString();
    expect(verifyOrgReadCheckpoint({ ...t.checkpoint, checkpointAt: at(3) }, opts).verdict).toBe('trusted');
    const backdated = verifyOrgReadCheckpoint({ ...t.checkpoint, checkpointAt: at(-READ_LOG_STAMP_SKEW_SECONDS - 1) }, opts);
    expect(backdated.brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    expect(backdated.brokenAt?.detail).toContain('the served checkpointAt');
  });

  it('fails outside its key window, at the signed time', () => {
    const t = testLog();
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const early = checkpointUnder(t.key, { treeSize: t.checkpoint.treeSize, rootHash: t.checkpoint.rootHash, iat: Math.floor(Date.parse(T0) / 1000) - 3600 });
    expect(verifyOrgReadCheckpoint(early, opts).brokenAt?.code).toBe('TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE');
    // Retired at T1 by a closure its successor signed; the tree head signs a later time.
    const g = makeKey();
    const k = makeKey();
    const genesis = statement('genesis', g, { signers: [g], activatedAt: T0 });
    const closure = statement('closure', g, { endorser: k, signers: [k], activatedAt: T0, retiredAt: T1, createdAt: T1 });
    const succ = statement('succession', k, { endorser: g, signers: [g, k], activatedAt: T1 });
    const doc = keyDocument([{ key: g, activatedAt: T0, retiredAt: T1, statements: [genesis, closure] }, { key: k, activatedAt: T1, statements: [succ] }]);
    const late = checkpointUnder(g, { treeSize: t.checkpoint.treeSize, rootHash: t.checkpoint.rootHash });
    const r = verifyOrgReadCheckpoint(late, { publicKeys: doc, trustAnchors: [`sha256:${g.digest}`] });
    expect(r.brokenAt?.code).toBe('TENANT_CHECKPOINT_KEY_EXPIRED');
    expect(r.verdict).toBe('failed');
  });

  it('fails under a key distrustedKeys voids from before its signed time', () => {
    const g = makeKey();
    const k = makeKey();
    const genesis = statement('genesis', g, { signers: [g], activatedAt: T0 });
    const succ = statement('succession', k, { endorser: g, signers: [g, k], activatedAt: T1 });
    const doc = keyDocument([{ key: g, activatedAt: T0, statements: [genesis] }, { key: k, activatedAt: T1, statements: [succ] }]);
    const rows = leavesUnder(k, 3);
    const head = checkpointUnder(k, { treeSize: 3, rootHash: rootOf(rows.map((r) => r.leaf_hash)) });
    const pin = `sha256:${g.digest}`;
    expect(verifyOrgReadCheckpoint(head, { publicKeys: doc, trustAnchors: [pin] }).verdict).toBe('trusted');
    const r = verifyOrgReadCheckpoint(head, { publicKeys: doc, trustAnchors: [pin], distrustedKeys: [`sha256:${k.digest}@2026-10-01T00:00:00.000000Z`] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('TENANT_CHECKPOINT_KEY_EXPIRED');
    expect(r.brokenAt?.detail).toContain('distrustedKeys');
    // Distrusted from after it was signed: it stands.
    expect(verifyOrgReadCheckpoint(head, { publicKeys: doc, trustAnchors: [pin], distrustedKeys: [`sha256:${k.digest}@2026-12-31T00:00:00.000000Z`] }).verdict).toBe('trusted');
  });

  it('an unsigned tree head after signing began fails; before it, proves nothing', () => {
    const t = testLog();
    const unsigned = checkpointUnder(t.key, { treeSize: t.checkpoint.treeSize, rootHash: t.checkpoint.rootHash, kid: '0000000000000000' });
    const r = verifyOrgReadCheckpoint({ ...unsigned, signingKeyId: null }, { publicKeys: t.keys, trustAnchors: [t.pin] });
    expect(r.brokenAt?.code).toBe('TENANT_CHECKPOINT_UNSIGNED');
    const before = verifyOrgReadCheckpoint({ ...unsigned, signingKeyId: null }, {});
    expect(before.valid).toBe(true);
    expect(before.checkpoint.state).toBe('unsigned');
    expect(before.verdict).toBe('unanchored');
  });

  it('throws on an input that is not a checkpoint and on an unknown option', () => {
    expect(() => verifyOrgReadCheckpoint({ data: [] } as unknown as OrgReadCheckpointInput)).toThrow(TypeError);
    expect(() => verifyOrgReadCheckpoint(testLog(1).checkpoint, { publicKey: {} } as never)).toThrow(TypeError);
    expect(() => verifyOrgReadCheckpoint(testLog(1).checkpoint, { distrustedKeys: [`sha256:${'a'.repeat(64)}`] })).toThrow(/trustAnchors/);
  });
});

describe('a witness co-signature', () => {
  const witness = generateKeyPairSync('ed25519');
  const witnessSpki = witness.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const es = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const esSpki = es.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  function cosigned(cp: OrgReadCheckpointInput, sig: string, keyId = 'auditor-1'): OrgReadCheckpointInput {
    return { ...cp, witnessKeyId: keyId, witnessSignature: sig, witnessCosignedAt: '2026-12-03T09:00:00.000Z' };
  }

  it('verifies over the tree head bytes in base64 or hex, and fails when altered', () => {
    const t = testLog();
    const bytes = Buffer.from(t.checkpoint.coseSign1Base64, 'base64');
    const raw = sign(null, bytes, witness.privateKey);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin], cosignerKeys: { 'auditor-1': witnessSpki } };
    for (const text of [raw.toString('base64'), raw.toString('hex')]) {
      const r = verifyOrgReadCheckpoint(cosigned(t.checkpoint, text), opts);
      expect(r.verdict).toBe('trusted');
      expect(r.checkpoint.cosignature.state).toBe('verified');
    }
    const altered = Buffer.from(raw);
    altered[0] ^= 0x01;
    const bad = verifyOrgReadCheckpoint(cosigned(t.checkpoint, altered.toString('base64')), opts);
    expect(bad.verdict).toBe('failed');
    expect(bad.brokenAt?.code).toBe('TENANT_CHECKPOINT_COSIGNATURE_INVALID');
    expect(bad.checkpoint.state).toBe('verified');
    expect(bad.checkpoint.cosignature.state).toBe('failed');
  });

  it('accepts an ECDSA co-signature as raw r||s or DER', () => {
    const t = testLog();
    const bytes = Buffer.from(t.checkpoint.coseSign1Base64, 'base64');
    const opts = { publicKeys: t.keys, cosignerKeys: [{ keyId: 'auditor-es', publicKey: esSpki }] };
    for (const dsaEncoding of ['ieee-p1363', 'der'] as const) {
      const sig = sign('sha256', bytes, { key: es.privateKey, dsaEncoding });
      expect(verifyOrgReadCheckpoint(cosigned(t.checkpoint, sig.toString('base64'), 'auditor-es'), opts).checkpoint.cosignature.state).toBe('verified');
    }
  });

  it('is not checked without its key, and fails when required', () => {
    const t = testLog();
    const sig = sign(null, Buffer.from(t.checkpoint.coseSign1Base64, 'base64'), witness.privateKey).toString('base64');
    const none = verifyOrgReadCheckpoint(cosigned(t.checkpoint, sig), { publicKeys: t.keys, trustAnchors: [t.pin] });
    expect(none.verdict).toBe('trusted');
    expect(none.checkpoint.cosignature.state).toBe('no_key');
    const required = verifyOrgReadCheckpoint(cosigned(t.checkpoint, sig), { publicKeys: t.keys, trustAnchors: [t.pin], requireCosignature: true });
    expect(required.brokenAt?.code).toBe('TENANT_CHECKPOINT_COSIGNATURE_INVALID');
    const absent = verifyOrgReadCheckpoint(t.checkpoint, { publicKeys: t.keys, trustAnchors: [t.pin], cosignerKeys: { 'auditor-1': witnessSpki }, requireCosignature: true });
    expect(absent.brokenAt?.code).toBe('TENANT_CHECKPOINT_COSIGNATURE_INVALID');
  });

  it('refuses a witness key that is not a public key', () => {
    expect(() => verifyOrgReadCheckpoint(testLog(1).checkpoint, { cosignerKeys: { w: 'bm90IGEga2V5' } })).toThrow(TypeError);
  });
});

describe('an inclusion proof', () => {
  it('holds for every leaf of an unbalanced tree, from the envelope or the listing', () => {
    const t = testLog(7);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    for (let m = 0; m < 7; m++) {
      const proof = proofOf(t.hashes, m);
      expect(verifyOrgReadProof(proof, t.checkpoint, t.rows[m]!, opts).verdict).toBe('trusted');
      expect(verifyOrgReadProof(proof, t.checkpoint, t.entries[m]!, opts).verdict).toBe('trusted');
    }
  });

  it('fails on a wrong index, a wrong path byte, or a proof for another tree', () => {
    const t = testLog(5);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const proof = proofOf(t.hashes, 2);
    const index = verifyOrgReadProof({ ...proof, leafIndex: 3 }, t.checkpoint, null, opts);
    expect(index.brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    expect(index.inclusion).toBe('failed');
    expect(verifyOrgReadProof(proof, t.checkpoint, t.entries[3]!, opts).brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    const path = [...proof.path];
    path[0] = `${path[0]!.slice(0, 62)}${path[0]!.endsWith('00') ? '01' : '00'}`;
    expect(verifyOrgReadProof({ ...proof, path }, t.checkpoint, t.rows[2]!, opts).brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    const smaller = proofOf(t.hashes.slice(0, 4), 2);
    expect(verifyOrgReadProof(smaller, t.checkpoint, t.rows[2]!, opts).brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
  });

  it('fails a proof or tree head missing a field the Server sends', () => {
    const t = testLog(3);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const { treeSize: _size, ...noSize } = proofOf(t.hashes, 1);
    expect(verifyOrgReadProof(noSize, t.checkpoint, null, opts).brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    const { logId: _log, ...noLog } = t.checkpoint;
    expect(verifyOrgReadCheckpoint(noLog, opts).brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    const { coseSign1Base64: _env, ...noEnvelope } = t.checkpoint;
    expect(() => verifyOrgReadCheckpoint(noEnvelope, opts)).toThrow(TypeError);
  });

  it('recomputes the leaf hash from the envelope bytes, so altered bytes under the served leaf_hash fail', () => {
    const t = testLog(5);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const row = { ...t.rows[1]! };
    const bytes = Buffer.from(row.cose_sign1, 'base64');
    bytes[bytes.length - 3] ^= 0x01;
    row.cose_sign1 = bytes.toString('base64');
    const r = verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, row, opts);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('TENANT_READ_LEAF_HASH_MISMATCH');
    expect(r.leaf.fieldsBound).toBe(false);
  });

  it('holds a dump row\'s columns to its signed claim', () => {
    const t = testLog(3);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    for (const edit of [{ record_id: '13c0d09f-e5f4-4543-9481-999999999999' }, { read_context: 'interactive:graph' }, { filter_applied: 'party-full' }, { read_at: '2026-12-01T00:00:00.000Z' }, { caller_key_id: '16089b1c-b45b-483c-b16f-000000000000' }]) {
      const r = verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, { ...t.rows[1]!, ...edit }, opts);
      expect(r.brokenAt?.code).toBe('TENANT_READ_CLAIM_MISMATCH');
    }
    // read_at is stamped when the row is written, after the claim was signed:
    // seconds later reads as the whole dump reads it; earlier than the signed
    // iat by more than the clock skew does not.
    const at = (row: { read_at: string }, seconds: number): string => new Date(Date.parse(row.read_at) + seconds * 1000).toISOString();
    expect(verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, { ...t.rows[1]!, read_at: at(t.rows[1]!, 4) }, opts).verdict).toBe('trusted');
    expect(verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, { ...t.rows[1]!, read_at: at(t.rows[1]!, -READ_LOG_STAMP_SKEW_SECONDS) }, opts).verdict).toBe('trusted');
    const backdated = verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, { ...t.rows[1]!, read_at: at(t.rows[1]!, -READ_LOG_STAMP_SKEW_SECONDS - 1) }, opts);
    expect(backdated.brokenAt?.code).toBe('TENANT_READ_CLAIM_MISMATCH');
    expect(backdated.brokenAt?.detail).toMatch(/the served read_at \S+ is more than 300 seconds before the signed iat \d+ \(\S+\), and the Server stamps it when it writes the row, after it signs the claim\.$/);
    const oidc = verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, { ...t.rows[1]!, actor_oidc_iss: 'https://idp.example', actor_oidc_sub: 'someone' }, opts);
    expect(oidc.brokenAt?.code).toBe('TENANT_READ_OIDC_MISMATCH');
  });
  it('reads an agent reader\'s leaf, whose signed owner is the agent and not the org', () => {
    const t = testLog(1);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const leaf = agentReaderLeaf(t.key, t.rows[0]!, '01a2a98b-4447-7a71-bbdd-fce45d834e72');
    const r = verifyOrgReadLog([leaf], [], opts);
    expect(r.findings).toEqual([]);
    expect(r.valid).toBe(true);
    // The reading key is still held to the signed actor.
    const other = verifyOrgReadLog([{ ...leaf, caller_key_id: '16089b1c-0000-4000-8000-000000000000' }], [], opts);
    expect(other.findings[0]?.code).toBe('TENANT_READ_CLAIM_MISMATCH');
    // Any other reader's owner is the org the log is of.
    const moved = verifyOrgReadLog([{ ...t.rows[0]!, org_id: '01a2a98b-4447-7a71-bbdd-fce45d834e72' }], [], opts);
    expect(moved.findings[0]?.code).toBe('TENANT_READ_CLAIM_MISMATCH');
  });
});

describe('a walk over the log', () => {
  it('holds a partial listing to the tree heads it reaches and says what it does not reach', () => {
    const t = testLog(6);
    const small = checkpointUnder(t.key, { id: '01a23af5-a06d-7378-9720-000000000004', treeSize: 4, rootHash: rootOf(t.hashes.slice(0, 4)), iat: Math.floor(Date.parse(CHECKPOINT_AT) / 1000) - 60 });
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const r = verifyOrgReadLog(t.entries.slice(0, 5), [t.checkpoint, small], opts);
    expect(r.verdict).toBe('trusted');
    expect(r.checkpoints.map((c) => c.leaves)).toEqual(['not_comparable', 'root_recomputed']);
    expect(r.heldTo).toMatchObject({ by: 'signed_checkpoint', treeSize: 4 });
    expect(r.heldTo.detail).toContain('leaves 4 to 4 are held by the listing alone');
    const middle = verifyOrgReadLog(t.entries.slice(2), [t.checkpoint], opts);
    expect(middle.checkpoints[0]!.leaves).toBe('not_comparable');
    expect(middle.heldTo.by).toBe('listing');
  });

  it('fails a leaf hash the tree head did not sign, a gap, a fork, and a page conflict', () => {
    const t = testLog(4);
    const opts = { publicKeys: t.keys, trustAnchors: [t.pin] };
    const swapped = t.entries.map((e, i) => (i === 2 ? { ...e, leafHash: 'ab'.repeat(32) } : e));
    expect(verifyOrgReadLog(swapped, [t.checkpoint], opts).brokenAt?.code).toBe('TENANT_CHECKPOINT_ROOT_MISMATCH');
    expect(verifyOrgReadLog([t.entries[0]!, t.entries[1]!, t.entries[3]!], [t.checkpoint], opts).brokenAt?.code).toBe('TENANT_READ_LEAF_INDEX_GAP');
    const fork = checkpointUnder(t.key, { id: '01a23af5-a06d-7378-9720-0000000000ff', treeSize: 4, rootHash: 'cd'.repeat(32) });
    expect(verifyOrgReadLog(t.entries, [t.checkpoint, fork], opts).findings.map((f) => f.code)).toContain('TENANT_CHECKPOINT_FORK');
    expect(verifyOrgReadLog([...t.entries, swapped[2]!], [t.checkpoint], opts).brokenAt?.code).toBe('EXPORT_PAGE_CONFLICT');
    // The same page given twice is one page.
    expect(verifyOrgReadLog([{ data: t.entries }, { data: t.entries }], [t.checkpoint], opts).verdict).toBe('trusted');
  });

  it('links each envelope to the one before it', () => {
    const t = testLog(3);
    const other = leavesUnder(t.key, 3, 60);
    const rows = [t.rows[0]!, other[1]!, t.rows[2]!];
    // other[1] links to other[0], whose hash differs from t.rows[0]'s.
    expect(verifyOrgReadLog(rows, [], { publicKeys: t.keys, trustAnchors: [t.pin] }).brokenAt?.code).toBe('TENANT_READ_CLAIM_MISMATCH');
  });

  it('refuses a walk across two orgs', () => {
    const t = testLog(2);
    expect(() => verifyOrgReadLog(t.entries, [{ ...t.checkpoint, orgId: '00000000-0000-0000-0000-000000000009' }])).toThrow(/orgs/);
  });
});

describe('the new codes', () => {
  it('carry a next step', () => {
    expect(suggestion('TENANT_READ_PROOF_INVALID')).toContain('audit path');
    expect(suggestion('TENANT_CHECKPOINT_COSIGNATURE_INVALID')).toContain('witness');
  });
});


