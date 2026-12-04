import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { readComplianceRecords } from '../attestation.js';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import { canonicalizeJson } from '../federation-wire.js';
import { resignedUnder } from './export-fixtures.js';
import { makeKey } from './key-statements-helpers.js';

/**
 * A COMPLIANCE_ATTESTATION entry in the shape the Server signs it
 * (`predicate.payload` = complianceRecordId, recordId, recordType, attestedBy,
 * attestedAt, contentHash), and the compliance record its GET serves.
 */
const key = makeKey();
const attestation = { framework: 'EU-AI-Act', article: '9', controls: [{ id: 'RM-1', status: 'met', note: 'reviewed 2026-11-30' }], score: 0.5 };
const contentHash = (body: unknown): string => `sha256:${createHash('sha256').update(canonicalizeJson(body)).digest('hex')}`;

function exportWithAttestation(edit: (payload: Record<string, unknown>) => void = () => {}): { exp: RecordAuditExportInput; record: Record<string, unknown> } {
  const crId = randomUUID();
  let recordId = '';
  let payload: Record<string, unknown> = {};
  const exp = resignedUnder(key, (i, stmt) => {
    if (i !== 2) return;
    const predicate = stmt['predicate'] as Record<string, unknown>;
    recordId = predicate['record_id'] as string;
    payload = {
      complianceRecordId: crId,
      recordId,
      recordType: 'risk_assessment',
      attestedBy: 'compliance-officer@example.com',
      attestedAt: '2026-12-03T08:11:44.300Z',
      contentHash: contentHash(attestation),
    };
    edit(payload);
    stmt['predicate'] = { ...predicate, entry_type: 'COMPLIANCE_ATTESTATION', payload };
  });
  exp.exportMetadata.signingPublicKeys = { [key.kid]: key.publicKey };
  delete exp.exportMetadata.signingKeyWindows;
  delete exp.exportMetadata.signingKeyStatements;
  const entry = exp.entries[2];
  if (!entry) throw new Error('fixture');
  entry.entryType = 'COMPLIANCE_ATTESTATION';
  entry.payload = payload;
  entry.integrity.contentBinding = 'verified';
  const record = {
    id: crId,
    recordId,
    orgId: exp.exportMetadata.orgId,
    recordType: 'risk_assessment',
    attestation,
    attestedBy: 'compliance-officer@example.com',
    attestedAt: '2026-12-03T08:11:44.300Z',
    createdAt: '2026-12-03T08:11:44.300Z',
    nextSteps: [],
  };
  return { exp, record };
}

describe('COMPLIANCE_ATTESTATION entries', () => {
  it('verify with attestedAt and contentHash signed, and report the Server\'s unsigned contentBinding apart from the verdict', () => {
    const { exp } = exportWithAttestation();
    const r = verifyAuditExport(exp);
    expect(r.brokenAt).toBeUndefined();
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.payload_binding).toBe('applied');
    expect(r.optionalChecks.attestation_bodies).toBe('skipped_no_input');
    expect(r.attestations.entries).toEqual([expect.objectContaining({ position: 3, entryType: 'COMPLIANCE_ATTESTATION', body: 'not_supplied', serverContentBinding: 'verified', contentHash: contentHash(attestation) })]);

    // The Server's answer does not move the verdict either way.
    (exp.entries[2] as { integrity: { contentBinding?: string } }).integrity.contentBinding = 'content_hash_mismatch';
    expect(verifyAuditExport(exp).valid).toBe(true);
  });

  it('binds a supplied compliance record by its id and holds its body to the signed contentHash', () => {
    const { exp, record } = exportWithAttestation();
    for (const supplied of [record, [record], { data: [record] }]) {
      const r = verifyAuditExport(exp, { complianceRecords: supplied as never });
      expect(r.optionalChecks.attestation_bodies).toBe('applied');
      expect(r.attestations.entries[0]?.body).toBe('matched');
      expect(r.valid).toBe(true);
    }
    // Key order is not content: RFC 8785 sorts it.
    const reordered = { ...record, attestation: { score: 0.5, controls: attestation.controls, article: '9', framework: 'EU-AI-Act' } };
    expect(verifyAuditExport(exp, { complianceRecords: reordered as never }).valid).toBe(true);
  });

  it('fails CONTENT_HASH_MISMATCH on an edited body', () => {
    const { exp, record } = exportWithAttestation();
    const edited = { ...record, attestation: { ...attestation, score: 0.9 } };
    const r = verifyAuditExport(exp, { complianceRecords: edited as never });
    expect(r.brokenAt).toMatchObject({ code: 'CONTENT_HASH_MISMATCH', position: 3 });
    expect(r.verdict).toBe('failed');
    expect(r.attestations.entries[0]?.body).toBe('mismatch');
  });

  it('fails CONTENT_FIELD_DRIFT on a field that is not the signed one, comparing attestedAt as an instant', () => {
    const { exp, record } = exportWithAttestation();
    for (const [field, value] of [['recordType', 'impact_assessment'], ['attestedBy', 'someone-else@example.com'], ['attestedAt', '2026-12-03T08:11:45.300Z'], ['recordId', randomUUID()]] as const) {
      expect(verifyAuditExport(exp, { complianceRecords: { ...record, [field]: value } as never }).brokenAt?.code, field).toBe('CONTENT_FIELD_DRIFT');
    }
    expect(verifyAuditExport(exp, { complianceRecords: { ...record, attestedAt: '2026-12-03T08:11:44.300+00:00' } as never }).valid).toBe(true);
  });

  it('fails CONTENT_BINDING_MALFORMED on a signed contentHash or attestedAt not in the Server\'s form, with or without a body', () => {
    for (const edit of [
      (p: Record<string, unknown>) => { p['contentHash'] = 'sha256:ABC'; },
      (p: Record<string, unknown>) => { p['contentHash'] = `sha512:${'a'.repeat(64)}`; },
      (p: Record<string, unknown>) => { p['attestedAt'] = 'yesterday'; },
      (p: Record<string, unknown>) => { p['attestedAt'] = 1796285504; },
    ]) {
      const { exp } = exportWithAttestation(edit);
      const r = verifyAuditExport(exp);
      expect(r.brokenAt?.code).toBe('CONTENT_BINDING_MALFORMED');
      expect(r.attestations.entries[0]?.body).toBe('malformed');
    }
  });

  it('reads an entry written before bodies were bound as unbound, and fails nothing', () => {
    const { exp } = exportWithAttestation((p) => { delete p['contentHash']; delete p['attestedAt']; });
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(true);
    expect(r.attestations.entries[0]?.body).toBe('unbound');
  });

  it('fails CONTENT_ROW_UNSIGNED on a record of this record that no entry names, and lists one of another record', () => {
    const { exp, record } = exportWithAttestation();
    const stray = { ...record, id: randomUUID() };
    expect(verifyAuditExport(exp, { complianceRecords: [record, stray] as never }).brokenAt?.code).toBe('CONTENT_ROW_UNSIGNED');
    const other = { ...record, id: randomUUID(), recordId: randomUUID() };
    const r = verifyAuditExport(exp, { complianceRecords: [other] as never });
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.attestation_bodies).toBe('not_checked');
    expect(r.attestations.otherRecords).toEqual([{ id: other.id, recordId: other.recordId }]);
  });

  it('throws TypeError on a complianceRecords item that is not a compliance record', () => {
    expect(() => readComplianceRecords({ id: 'x' })).toThrow(TypeError);
    expect(() => readComplianceRecords([{ data: 1 }])).toThrow(TypeError);
    const { exp } = exportWithAttestation();
    expect(() => verifyAuditExport(exp, { complianceRecords: 'nope' as never })).toThrow(TypeError);
  });
});
