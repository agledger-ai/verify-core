import { createHash, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { describe, expect, it } from 'vitest';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import type { VerificationKey } from '../chain.js';
import { verifyExportCheckpoint } from '../export-evidence.js';
import { load, resignedUnder } from './export-fixtures.js';
import { makeKey, type TestKey } from './key-statements-helpers.js';

const DUMP = join(import.meta.dirname, 'fixtures', 'server-3.0.0', 'dump', 'valid');
const ndjson = (name: string): Array<Record<string, unknown>> =>
  readFileSync(join(DUMP, name), 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as Record<string, unknown>);

const RECORD = '13c0d09f-e5f4-4543-9481-8a2ad4c585cc';
const sha256 = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');

/**
 * A record export built from the dump vector's rows, with the record's
 * checkpoint embedded the way the Server embeds it: every envelope here is
 * one the Server signed.
 */
function withCheckpoint(): RecordAuditExportInput {
  const meta = load('valid.json').exportMetadata;
  const rows = ndjson('audit_vault.ndjson').filter((r) => r['record_id'] === RECORD);
  const cp = ndjson('vault_checkpoints.ndjson').find((c) => c['record_id'] === RECORD);
  if (!cp) throw new Error('fixture: no checkpoint for the record');
  // Read after the dump's rows were signed: the export's own metadata is another read's.
  const readAfter = [...rows, cp].map((r) => Date.parse(r['created_at'] as string)).reduce((a, b) => Math.max(a, b));
  return {
    exportMetadata: {
      ...meta,
      exportDate: new Date(readAfter + 2000).toISOString(),
      recordId: RECORD,
      totalEntries: rows.length,
      expectedEntries: null,
      checkpointEvidence: {
        version: 1,
        chainKey: RECORD,
        coverage: 'tip_covered',
        lastEntryPosition: rows.length,
        coveredThroughPosition: cp['chain_position'] as number,
        checkpoint: {
          id: cp['id'] as string,
          chainPosition: cp['chain_position'] as number,
          chainTipHash: `sha256:${cp['payload_hash'] as string}`,
          signingKeyId: cp['signing_key_id'] as string,
          createdAt: cp['created_at'] as string,
          coseSign1: cp['cose_sign1'] as string,
          coseSign1Sha256: sha256(Buffer.from(cp['cose_sign1'] as string, 'base64')),
          envelopeVerified: true,
        },
      },
    },
    entries: rows.map((r) => ({
      chainPosition: r['chain_position'] as number,
      createdAt: r['created_at'] as string,
      recordId: RECORD,
      entryType: r['entry_type'] as string,
      payload: r['payload'] as Record<string, unknown>,
      integrity: {
        payloadHash: r['payload_hash'] as string,
        previousHash: r['previous_hash'] as string | null,
        coseSign1: r['cose_sign1'] as string,
        signingKeyId: r['signing_key_id'] as string | null,
      },
    })),
  };
}

const checkpointOf = (exp: RecordAuditExportInput) => {
  const cp = exp.exportMetadata.checkpointEvidence?.checkpoint;
  if (!cp) throw new Error('fixture: no checkpoint');
  return cp;
};

describe('checkpointEvidence', () => {
  it('verifies the embedded checkpoint against the chain, and anchors it like the entries', () => {
    const exp = withCheckpoint();
    const r = verifyAuditExport(exp);
    expect(r.brokenAt).toBeUndefined();
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.checkpoint_evidence).toBe('applied');
    expect(r.checkpointEvidence).toEqual({ position: 3, state: 'verified' });

    const anchored = verifyAuditExport(exp, { trustAnchors: [exp.exportMetadata.anchoredFrom as string] });
    expect(anchored.verdict).toBe('trusted');
    expect(anchored.checkpointEvidence.state).toBe('verified');
  });

  it('is skipped when the export embeds no checkpoint', () => {
    const r = verifyAuditExport(load('valid.json'));
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.checkpoint_evidence).toBe('skipped_no_input');
    expect(r.checkpointEvidence).toEqual({ position: null, state: 'absent' });
  });

  it('fails CHECKPOINT_ROW_MISSING when entries the checkpoint signs were cut, whatever the counts say', () => {
    const exp = withCheckpoint();
    exp.entries.pop();
    exp.exportMetadata.totalEntries = 2;
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.code).toBe('CHECKPOINT_ROW_MISSING');
    expect(r.brokenAt?.position).toBe(3);
  });

  it('fails CHECKPOINT_ROW_MISSING when a coverage that names a checkpoint embeds none', () => {
    const exp = withCheckpoint();
    const ev = exp.exportMetadata.checkpointEvidence;
    if (ev) ev.checkpoint = null;
    expect(verifyAuditExport(exp).brokenAt?.code).toBe('CHECKPOINT_ROW_MISSING');
  });

  it('fails CHECKPOINT_HASH_MISMATCH when the tip is not the entry at its position', () => {
    const exp = withCheckpoint();
    checkpointOf(exp).chainTipHash = `sha256:${'0'.repeat(64)}`;
    expect(verifyAuditExport(exp).brokenAt?.code).toBe('CHECKPOINT_HASH_MISMATCH');
  });

  it('fails CHECKPOINT_CLAIM_MISMATCH on another record\'s checkpoint, and on a coseSign1Sha256 that is not its bytes', () => {
    const exp = withCheckpoint();
    const other = ndjson('vault_checkpoints.ndjson').find((c) => c['record_id'] !== RECORD);
    if (!other) throw new Error('fixture: no second checkpoint');
    const cp = checkpointOf(exp);
    cp.coseSign1 = other['cose_sign1'] as string;
    cp.coseSign1Sha256 = sha256(Buffer.from(cp.coseSign1, 'base64'));
    const r = verifyAuditExport(exp);
    expect(r.brokenAt?.code).toBe('CHECKPOINT_CLAIM_MISMATCH');

    const hashed = withCheckpoint();
    checkpointOf(hashed).coseSign1Sha256 = '0'.repeat(64);
    expect(verifyAuditExport(hashed).brokenAt?.code).toBe('CHECKPOINT_CLAIM_MISMATCH');
  });

  it('fails CHECKPOINT_SIGNATURE_INVALID on a flipped signature byte', () => {
    const exp = withCheckpoint();
    const cp = checkpointOf(exp);
    const bytes = Buffer.from(cp.coseSign1, 'base64');
    bytes[bytes.length - 1] = (bytes.at(-1) ?? 0) ^ 1;
    cp.coseSign1 = bytes.toString('base64');
    cp.coseSign1Sha256 = sha256(bytes);
    expect(verifyAuditExport(exp).brokenAt?.code).toBe('CHECKPOINT_SIGNATURE_INVALID');
  });

  it('fails CHECKPOINT_CLAIM_MISMATCH when the key id is nulled beside a signed kid', () => {
    const exp = withCheckpoint();
    checkpointOf(exp).signingKeyId = null;
    // The signed kid is the key's, so nulling the column is a claim mismatch first.
    expect(verifyAuditExport(exp).brokenAt?.code).toBe('CHECKPOINT_CLAIM_MISMATCH');
  });

  it('places the checkpoint by its signed iat: an edited createdAt moves nothing, and a key activated after it fails CHECKPOINT_KEY_NOT_YET_ACTIVE', () => {
    const exp = withCheckpoint();
    checkpointOf(exp).createdAt = '2020-01-01T00:00:00.000Z';
    expect(verifyAuditExport(exp).brokenAt).toBeUndefined();

    const cp = checkpointOf(exp);
    const real = exp.exportMetadata.signingPublicKeys?.[cp.signingKeyId as string] as string;
    const iat = 1796285505; // the iat the fixture checkpoint signs
    const keyed = (activatedAt: string) => new Map<string, VerificationKey>([[cp.signingKeyId as string, { keyId: cp.signingKeyId as string, spkiBase64: real, source: 'embedded', activatedAt }]]);
    const entryView = exp.entries.map((e) => ({ chainPosition: e.chainPosition as number, payloadHash: e.integrity.payloadHash }));
    const at = (s: number) => new Date(s * 1000).toISOString();
    expect(verifyExportCheckpoint(RECORD, exp.exportMetadata.checkpointEvidence, entryView, keyed(at(iat + 300)), null).report.state).toBe('verified');
    expect(verifyExportCheckpoint(RECORD, exp.exportMetadata.checkpointEvidence, entryView, keyed(at(iat + 301)), null).finding?.code).toBe('CHECKPOINT_KEY_NOT_YET_ACTIVE');
  });

  it('fails CHECKPOINT_KEY_UNANCHORED on a key the walk does not anchor', () => {
    const exp = withCheckpoint();
    const cp = checkpointOf(exp);
    const real = exp.exportMetadata.signingPublicKeys?.[cp.signingKeyId as string] as string;
    const keys = new Map<string, VerificationKey>([[cp.signingKeyId as string, { keyId: cp.signingKeyId as string, spkiBase64: real, source: 'embedded', trust: 'unanchored' }]]);
    const r = verifyExportCheckpoint(RECORD, exp.exportMetadata.checkpointEvidence, exp.entries.map((e) => ({ chainPosition: e.chainPosition as number, payloadHash: e.integrity.payloadHash })), keys, null);
    expect(r.finding?.code).toBe('CHECKPOINT_KEY_UNANCHORED');
  });
});

// --- Receipts ---

const leafHash = (d: Uint8Array): Buffer => createHash('sha256').update(Buffer.concat([Buffer.from([0]), d])).digest();
const nodeHash = (l: Uint8Array, r: Uint8Array): Buffer => createHash('sha256').update(Buffer.concat([Buffer.from([1]), l, r])).digest();
const split = (n: number): number => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function mth(leaves: Uint8Array[]): Buffer {
  if (leaves.length === 1) return leafHash(leaves[0] as Uint8Array);
  const k = split(leaves.length);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
function path(m: number, leaves: Uint8Array[]): Buffer[] {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return m < k ? [...path(m, leaves.slice(0, k)), mth(leaves.slice(k))] : [...path(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}

/** A Receipt the way the Server encodes one, signed by `key`. */
function receiptFor(key: TestKey, leaves: Uint8Array[], index: number, treeSize = leaves.length): string {
  const tree = leaves.slice(0, treeSize);
  const root = mth(tree);
  const cwt = new Map<number, unknown>([[1, 'https://agledger.local'], [2, RECORD], [6, 1796285503]]);
  const ph = new Map<number, unknown>([[1, -8], [3, 'application/vnd.in-toto+cbor'], [4, Uint8Array.from(Buffer.from(key.kid, 'hex'))], [15, cwt], [395, 1]]);
  const prot = cborEncode(ph, rfc8949EncodeOptions);
  const priv = { key: Buffer.from(key.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
  const sig = sign(null, cborEncode(['Signature1', prot, new Uint8Array(0), Uint8Array.from(root)], rfc8949EncodeOptions), priv);
  const vdp = new Map<number, unknown>([[-1, [treeSize, index, path(index, tree).map((p) => Uint8Array.from(p))]]]);
  const uh = new Map<number, unknown>([[396, vdp]]);
  return Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, uh, Uint8Array.from(root), Uint8Array.from(sig)], rfc8949EncodeOptions))]).toString('base64');
}

function withReceipts(): { exp: RecordAuditExportInput; key: TestKey; leaves: Uint8Array[] } {
  const key = makeKey();
  const exp = resignedUnder(key);
  exp.exportMetadata.signingPublicKeys = { [key.kid]: key.publicKey };
  delete exp.exportMetadata.signingKeyWindows;
  delete exp.exportMetadata.signingKeyStatements;
  const leaves = exp.entries.map((e) => Uint8Array.from(Buffer.from(e.integrity.coseSign1, 'base64')));
  exp.entries.forEach((e, i) => { e.integrity.receipt = receiptFor(key, leaves, i); });
  return { exp, key, leaves };
}

describe('receipts', () => {
  it('verifies a Receipt on every entry', () => {
    const { exp } = withReceipts();
    const r = verifyAuditExport(exp);
    expect(r.brokenAt).toBeUndefined();
    expect(r.optionalChecks.receipts).toBe('applied');
    expect(r.receipts).toEqual({ present: 3, verified: 3 });
  });

  it('is skipped on an export without receipts', () => {
    const r = verifyAuditExport(load('valid.json'));
    expect(r.optionalChecks.receipts).toBe('skipped_no_input');
    expect(r.receipts).toEqual({ present: 0, verified: 0 });
  });

  it('fails RECEIPT_INVALID on a Receipt for another leaf, a missing one, a foreign signer, or a proof that misses the root', () => {
    const swapped = withReceipts();
    const [a, b] = swapped.exp.entries;
    if (!a || !b) throw new Error('fixture');
    [a.integrity.receipt, b.integrity.receipt] = [b.integrity.receipt, a.integrity.receipt];
    expect(verifyAuditExport(swapped.exp).brokenAt?.code).toBe('RECEIPT_INVALID');

    const missing = withReceipts();
    delete missing.exp.entries[1]?.integrity.receipt;
    expect(verifyAuditExport(missing.exp).brokenAt).toMatchObject({ code: 'RECEIPT_INVALID', position: 2 });

    const foreign = withReceipts();
    const other = makeKey();
    const e0 = foreign.exp.entries[0];
    if (!e0) throw new Error('fixture');
    e0.integrity.receipt = receiptFor({ ...other, kid: foreign.key.kid }, foreign.leaves, 0);
    expect(verifyAuditExport(foreign.exp).brokenAt?.code).toBe('RECEIPT_INVALID');

    const wrongLeaf = withReceipts();
    const forged = [...wrongLeaf.leaves];
    forged[2] = Uint8Array.from([1, 2, 3]);
    const e2 = wrongLeaf.exp.entries[2];
    if (!e2) throw new Error('fixture');
    e2.integrity.receipt = receiptFor(wrongLeaf.key, forged, 2);
    expect(verifyAuditExport(wrongLeaf.exp).brokenAt?.code).toBe('RECEIPT_INVALID');
  });

  it('accepts a Receipt over an earlier, smaller tree that still holds the entry', () => {
    const { exp, key, leaves } = withReceipts();
    const e0 = exp.entries[0];
    if (!e0) throw new Error('fixture');
    e0.integrity.receipt = receiptFor(key, leaves, 0, 1);
    expect(verifyAuditExport(exp).receipts).toEqual({ present: 3, verified: 3 });
  });
});
