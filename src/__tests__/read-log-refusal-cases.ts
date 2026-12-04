import { generateKeyPairSync, sign } from 'node:crypto';
import { expect, it } from 'vitest';
import { verifyOrgReadCheckpoint, verifyOrgReadLog, verifyOrgReadProof } from '../read-log.js';
import { proofOf, serverReadLog, testLog } from './read-log-fixtures.js';

/**
 * The cases both host-refusal simulations run, against the read log a Server
 * signed under Ed25519 (and one signed under ES256, which a FIPS provider
 * computes, co-signed under Ed25519).
 */
export function refusedHostCases(): void {
  const real = serverReadLog();
  const cp = real.checkpoints[0]!;
  const hashes = real.entries.map((e) => e.leafHash);

  it('reads a genuine tree head, proof and walk unverifiable, pinned or not', () => {
    for (const options of [{ publicKeys: real.keys, trustAnchors: [real.pin] }, { publicKeys: real.keys }]) {
      const head = verifyOrgReadCheckpoint(cp, options);
      expect(head.verdict).toBe('unverifiable');
      expect(head.valid).toBe(false);
      expect(head.checkpoint.state).toBe('not_checked');
      expect(head.uncomputable.count).toBeGreaterThanOrEqual(1);
      expect(head.uncomputable.algorithms).toContainEqual({ algorithm: 'Ed25519', cause: 'host' });
      expect(head.brokenAt?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
      for (const leaf of [real.dumpRows[1]!, real.entries[1]!]) {
        expect(verifyOrgReadProof(proofOf(hashes, 1), cp, leaf, options).verdict).toBe('unverifiable');
      }
      expect(verifyOrgReadLog(real.dumpRows, real.checkpoints, options).verdict).toBe('unverifiable');
    }
  });

  it('still fails what it can compute without the signature', () => {
    const options = { publicKeys: real.keys, trustAnchors: [real.pin] };
    const root = verifyOrgReadCheckpoint({ ...cp, rootHash: '00'.repeat(32) }, options);
    expect(root.verdict).toBe('failed');
    expect(root.brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    const path = proofOf(hashes, 0);
    const bad = verifyOrgReadProof({ ...path, path: ['00'.repeat(32)] }, cp, real.entries[0]!, options);
    expect(bad.verdict).toBe('failed');
    expect(bad.brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    const row = { ...real.dumpRows[0]! };
    const bytes = Buffer.from(row.cose_sign1, 'base64');
    bytes[bytes.length - 2] ^= 0x01;
    row.cose_sign1 = bytes.toString('base64');
    expect(verifyOrgReadProof(path, cp, row, options).brokenAt?.code).toBe('TENANT_READ_LEAF_HASH_MISMATCH');
  });

  it('leaves an Ed25519 co-signature not checked, and a required one unverifiable, on a tree head it verifies', () => {
    const t = testLog(3, 'ES256');
    const witness = generateKeyPairSync('ed25519');
    const spki = witness.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const sig = sign(null, Buffer.from(t.checkpoint.coseSign1Base64, 'base64'), witness.privateKey).toString('base64');
    const cosigned = { ...t.checkpoint, witnessKeyId: 'auditor', witnessSignature: sig, witnessCosignedAt: '2026-12-03T09:00:00.000Z' };
    const options = { publicKeys: t.keys, trustAnchors: [t.pin], cosignerKeys: { auditor: spki } };
    const seen = verifyOrgReadCheckpoint(cosigned, options);
    expect(seen.checkpoint.state).toBe('verified');
    expect(seen.checkpoint.cosignature.state).toBe('not_checked');
    expect(seen.verdict).toBe('trusted');
    const required = verifyOrgReadCheckpoint(cosigned, { ...options, requireCosignature: true });
    expect(required.verdict).toBe('unverifiable');
    expect(required.uncomputable.algorithms).toContainEqual({ algorithm: 'Ed25519', cause: 'host' });
  });
}
