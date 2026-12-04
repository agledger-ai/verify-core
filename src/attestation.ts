/**
 * COMPLIANCE_ATTESTATION and AI_IMPACT_ASSESSMENT entries bind a body the
 * chain does not carry: the entry signs `contentHash`, `sha256:` and the hex
 * SHA-256 of the RFC 8785 form of the stored attestation, beside the fields
 * of its compliance record (`complianceRecordId`, `recordId`, `recordType`,
 * `attestedBy`, `attestedAt`). The body is served by
 * `GET /v1/records/{id}/compliance-records/{complianceRecordId}`; given that
 * response, it is held to the hash and the fields to the values the entry
 * signs. The export's `integrity.contentBinding` is the Server's own answer
 * to the same question, unsigned, and is reported beside the verdict.
 */
import type { CheckApplicability } from './chain.js';
import { decodeSignedClaim } from './claim.js';
import type { FailureCode } from './failures.js';
import { canonicalizeJson } from './federation-wire.js';
import { instantMs } from './instant.js';
import { sha256HexString } from './primitives.js';

/** The entry types whose signed payload binds a body by `contentHash`. */
export const CONTENT_BOUND_ENTRY_TYPES: ReadonlySet<string> = new Set(['COMPLIANCE_ATTESTATION', 'AI_IMPACT_ASSESSMENT']);

/** The form of a signed `contentHash`. */
export const CONTENT_HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

/** A compliance record as `GET /v1/records/{id}/compliance-records/{complianceRecordId}` serves it (the fields read here). */
export interface ComplianceRecordInput {
  id: string;
  recordId: string;
  recordType: string;
  /** The stored attestation body the entry's `contentHash` is taken over. */
  attestation: unknown;
  attestedBy: string;
  attestedAt: string;
  [key: string]: unknown;
}

/** The fields of one export entry the attestation check reads. */
export interface AttestationEntryView {
  chainPosition: number;
  coseSign1: unknown;
  /** The export's `integrity.contentBinding`: the Server's answer, unsigned. */
  contentBinding?: unknown;
}

/** What one content-bound entry showed. */
export interface AttestationEntryReport {
  position: number;
  entryType: string;
  /** The `complianceRecordId` the entry signs, or null on one that signs none. */
  complianceRecordId: string | null;
  /** The signed `contentHash`, or null when the entry signs none (written before the Server bound bodies). */
  contentHash: string | null;
  /**
   * `matched`: a supplied body hashes to the signed contentHash and its fields
   * equal the signed ones. `mismatch`: see the finding. `not_supplied`: no
   * body for it was given. `unbound`: the entry signs no contentHash, so no
   * body is bound to it. `malformed`: the signed contentHash or attestedAt is
   * not in the form the Server writes.
   */
  body: 'matched' | 'mismatch' | 'not_supplied' | 'unbound' | 'malformed';
  /**
   * The export's `integrity.contentBinding` for the entry: the Server's own
   * statement, unsigned, kept out of the verdict. Null when the export
   * carries none.
   */
  serverContentBinding: string | null;
  detail: string;
}

/** What the attestation check found on an export. */
export interface AttestationReport {
  /**
   * `skipped_no_input` with no `complianceRecords` given, `applied` once a
   * supplied body was held to an entry, `not_checked` when bodies were given
   * and none belonged to this record.
   */
  applicability: CheckApplicability;
  entries: AttestationEntryReport[];
  /** Supplied compliance records that belong to another record: listed, never judged. */
  otherRecords: Array<{ id: string; recordId: string }>;
}

export interface AttestationFinding {
  position: number;
  code: FailureCode;
  detail: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * The compliance records a caller supplied, in any of the forms they are
 * served in: one response, an array of them, or the list endpoint's
 * `{ data: [...] }`. Throws `TypeError` on anything else, or on an item that
 * is not a compliance record.
 */
export function readComplianceRecords(input: unknown): ComplianceRecordInput[] {
  const list: unknown[] = Array.isArray(input)
    ? (input as unknown[]).flatMap((x: unknown): unknown[] => (isRecord(x) && Array.isArray(x['data']) && !('attestation' in x) ? (x['data'] as unknown[]) : [x]))
    : isRecord(input) && Array.isArray(input['data']) && !('attestation' in input)
      ? (input['data'] as unknown[])
      : [input];
  return list.map((item, i) => {
    if (!isRecord(item) || typeof item['id'] !== 'string' || typeof item['recordId'] !== 'string'
      || typeof item['recordType'] !== 'string' || !('attestation' in item)
      || typeof item['attestedBy'] !== 'string' || typeof item['attestedAt'] !== 'string') {
      throw new TypeError(`complianceRecords[${i}] is not a compliance record as GET /v1/records/{id}/compliance-records/{complianceRecordId} serves it: { id, recordId, recordType, attestation, attestedBy, attestedAt, ... }.`);
    }
    return item as ComplianceRecordInput;
  });
}

/** Whether two instants name the same millisecond, or are the same string. */
function sameInstant(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = instantMs(a);
  return !Number.isNaN(x) && x === instantMs(b);
}

/**
 * Check every content-bound entry of an export: the signed `contentHash` and
 * `attestedAt` are in the forms the Server writes (CONTENT_BINDING_MALFORMED),
 * and, for each supplied compliance record, the body hashes to the signed
 * contentHash (CONTENT_HASH_MISMATCH) and its fields equal the signed ones
 * (CONTENT_FIELD_DRIFT). A supplied record of this record that no entry names
 * is CONTENT_ROW_UNSIGNED; one of another record is listed and not judged.
 */
export function verifyAttestations(
  recordId: string,
  entries: readonly AttestationEntryView[],
  supplied: readonly ComplianceRecordInput[] | undefined,
): { report: AttestationReport; findings: AttestationFinding[] } {
  const findings: AttestationFinding[] = [];
  const report: AttestationReport = {
    applicability: supplied === undefined || supplied.length === 0 ? 'skipped_no_input' : 'not_checked',
    entries: [],
    otherRecords: [],
  };
  const byId = new Map((supplied ?? []).map((body) => [body.id.toLowerCase(), body]));
  const named = new Set<string>();

  for (const e of entries) {
    const claim = typeof e.coseSign1 === 'string' ? decodeSignedClaim(Buffer.from(e.coseSign1, 'base64')) : null;
    const entryType = claim?.predicate['entry_type'];
    if (claim === null || typeof entryType !== 'string' || !CONTENT_BOUND_ENTRY_TYPES.has(entryType)) continue;
    const payload = isRecord(claim.predicate['payload']) ? claim.predicate['payload'] : {};
    const crId = typeof payload['complianceRecordId'] === 'string' ? payload['complianceRecordId'] : null;
    if (crId !== null) named.add(crId.toLowerCase());
    const contentHash = typeof payload['contentHash'] === 'string' ? payload['contentHash'] : null;
    const at = e.chainPosition;
    const server = typeof e.contentBinding === 'string' ? e.contentBinding : null;
    const push = (body: AttestationEntryReport['body'], detail: string): void => {
      report.entries.push({ position: at, entryType, complianceRecordId: crId, contentHash, body, serverContentBinding: server, detail });
    };
    const label = `${entryType} at position ${at}`;

    const malformed: string[] = [];
    if ('contentHash' in payload && (contentHash === null || !CONTENT_HASH_PATTERN.test(contentHash))) {
      malformed.push(`contentHash ${JSON.stringify(payload['contentHash'])} is not sha256: and 64 lowercase hex characters`);
    }
    if ('attestedAt' in payload && (typeof payload['attestedAt'] !== 'string' || Number.isNaN(instantMs(payload['attestedAt'])))) {
      malformed.push(`attestedAt ${JSON.stringify(payload['attestedAt'])} is not an RFC 3339 instant`);
    }
    if (malformed.length > 0) {
      const detail = `${label}: the signed ${malformed.join(', and the signed ')}.`;
      push('malformed', detail);
      findings.push({ position: at, code: 'CONTENT_BINDING_MALFORMED', detail });
      continue;
    }
    if (contentHash === null) {
      push('unbound', `${label}: signs no contentHash, so no body is bound to it.`);
      continue;
    }
    const body = crId !== null ? byId.get(crId.toLowerCase()) : undefined;
    if (body === undefined) {
      push('not_supplied', `${label}: signs contentHash ${contentHash} for compliance record ${crId ?? '(none named)'}; its body was not supplied.`);
      continue;
    }
    report.applicability = 'applied';
    let actual: string;
    try {
      actual = `sha256:${sha256HexString(canonicalizeJson(body.attestation))}`;
    } catch {
      actual = '(not canonicalizable under RFC 8785)';
    }
    if (actual !== contentHash) {
      const detail = `${label}: the supplied body of compliance record ${body.id} hashes to ${actual}, and the entry signs ${contentHash}.`;
      push('mismatch', detail);
      findings.push({ position: at, code: 'CONTENT_HASH_MISMATCH', detail });
      continue;
    }
    const drift: string[] = [];
    for (const field of ['recordId', 'recordType', 'attestedBy', 'attestedAt'] as const) {
      if (!(field in payload)) continue;
      const signed = payload[field];
      const same = field === 'attestedAt' ? sameInstant(signed, body[field])
        : field === 'recordId' ? typeof signed === 'string' && signed.toLowerCase() === body.recordId.toLowerCase()
          : signed === body[field];
      if (!same) drift.push(`${field} ${JSON.stringify(body[field])} where the entry signs ${JSON.stringify(signed)}`);
    }
    if (drift.length > 0) {
      const detail = `${label}: the supplied compliance record ${body.id} has ${drift.join('; ')}.`;
      push('mismatch', detail);
      findings.push({ position: at, code: 'CONTENT_FIELD_DRIFT', detail });
      continue;
    }
    push('matched', `${label}: the supplied body of compliance record ${body.id} hashes to the signed contentHash, and its fields are the signed ones.`);
  }

  for (const body of supplied ?? []) {
    if (named.has(body.id.toLowerCase())) continue;
    if (body.recordId.toLowerCase() !== recordId.toLowerCase()) {
      report.otherRecords.push({ id: body.id, recordId: body.recordId });
      continue;
    }
    report.applicability = 'applied';
    findings.push({
      position: 0,
      code: 'CONTENT_ROW_UNSIGNED',
      detail: `Compliance record ${body.id} belongs to record ${recordId}, and no COMPLIANCE_ATTESTATION entry of its chain names it.`,
    });
  }
  return { report, findings };
}
