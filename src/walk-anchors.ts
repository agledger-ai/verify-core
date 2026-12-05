/**
 * Anchor documents and listed checkpoints held to a page walk: the inputs
 * sorted by the chain they sign, the judged-through time a walk's read time
 * gives, the acknowledgements of lost history a walk's platform-ops chain
 * holds, and the walk-wide anchor report.
 *
 * Each chain the walk holds is compared with its own documents as a record
 * export's chain is (`compareCheckpointAnchors`), with three differences a
 * walk brings. Its read time is the latest page's (each page's own
 * `exportMetadata.exportDate`, or for pages that state none the caller's
 * `exportDate`; an anchor signed after it less one second is not judged),
 * or, with none, the rule a dump follows: an anchor at or below the last
 * entry held is judged and one above it is not. A chain the walk holds in
 * part is judged only at the positions it holds. And the acknowledgements
 * come from the walk's own platform-ops chain, when the walk holds it whole.
 */
import type { CheckApplicability } from './chain.js';
import {
  anchorDocumentChainKey,
  rewindAcknowledgementOf,
  unreadableAnchorVerdict,
  type AnchorDocumentInput,
  type AnchorVerdict,
  type RewindAcknowledgement,
} from './anchors.js';
import type { VerifyExportResult } from './audit-export.js';
import type { ExportPageRow } from './export-pages.js';
import { rfc3339Ms } from './instant.js';
import type { VaultCheckpointRow, VaultCheckpointsPage } from './walk-checkpoints.js';

/** Where a walk's acknowledgements of lost history came from. */
export interface WalkAcknowledgements {
  /**
   * `platform-ops-chain`: the RESTORE_EPOCH entries of the platform-ops
   * chain the walk holds whole (a walk under a platform key), each verified
   * with its link. `checkpoint-evidence`: the schema chain's
   * `checkpointEvidence.acknowledgedRewinds`. `given`: only those the
   * caller gave (`acknowledgements`), each verified from its own envelope.
   * `pages`: those a bulk walk's pages carry (`exportMetadata.acknowledgedRewinds`,
   * Server 4.0.0), with any given, each verified from its own envelope.
   * The first two add those carried or given to their own. `none`: no acknowledgement is
   * in reach, so none accounts for a disagreement.
   */
  source: 'platform-ops-chain' | 'checkpoint-evidence' | 'pages' | 'given' | 'none';
  detail: string;
  items: Array<{ entryId: string | null; chainPosition: number; state: RewindAcknowledgement['state']; iat: number }>;
}

/** The anchor documents against the chains of a walk. */
export interface WalkAnchorsReport {
  /** `skipped_no_input` with no documents, `applied` once one was compared, `not_checked` when none could be. */
  applicability: CheckApplicability;
  /**
   * The latest signed iat judged on a chain read by the walk's read time
   * (`readTime.exportDate` less one second), or null when no page was dated.
   * A schema chain whose checkpoint block was applied is judged by the
   * block's own `anchorsJudgedThroughIat`, which its
   * `anchors.judgedThroughIat` reports.
   */
  judgedThroughIat: number | null;
  /**
   * Where `judgedThroughIat` came from: `pages`, a page's own
   * `exportMetadata.exportDate`; `exportDate`, the caller's option;
   * `checkpointEvidence`, the schema chain's checkpoint block (its
   * `anchorsJudgedThroughIat`, or its `evidenceReadAt` on pages that state no
   * read time).
   */
  judgedThroughSource: 'pages' | 'exportDate' | 'checkpointEvidence' | null;
  acknowledgements: WalkAcknowledgements;
  /** Every document's verdict, with the chain it was compared with (null for one no chain could be read from). */
  verdicts: Array<AnchorVerdict & { chainKey: string | null }>;
  counts: { agree: number; disagree: number; accounted: number; notComparable: number };
}

/** The latest signed iat judged against a walk read at `exportDate`: its whole second less one, or null. */
export function judgedThroughOf(exportDate: string | null | undefined): number | null {
  if (typeof exportDate !== 'string') return null;
  const ms = rfc3339Ms(exportDate);
  return Number.isNaN(ms) ? null : Math.floor(ms / 1000) - 1;
}

/** The `judgedThroughSource` a page read-time source gives. */
export function judgedThroughSourceOf(source: 'pages' | 'option' | 'checkpoint_evidence' | null): WalkAnchorsReport['judgedThroughSource'] {
  return source === 'pages' ? 'pages' : source === 'option' ? 'exportDate' : source === 'checkpoint_evidence' ? 'checkpointEvidence' : null;
}

/** Throw `TypeError` on an `anchorDocuments` option that is not `{ source, document, objectKey? }[]`. */
export function assertWalkAnchorDocuments(fn: string, value: unknown): void {
  if (value === undefined) return;
  if (!Array.isArray(value)) throw new TypeError(`${fn}: anchorDocuments must be an array of { source, document, objectKey? }.`);
  value.forEach((d: unknown, i) => {
    const r = d as Record<string, unknown> | null;
    if (r === null || typeof r !== 'object' || typeof r['source'] !== 'string' || !('document' in r) || (r['objectKey'] !== undefined && typeof r['objectKey'] !== 'string')) {
      throw new TypeError(`${fn}: anchorDocuments[${i}] is not { source: string, document: <parsed JSON>, objectKey?: string }.`);
    }
  });
}

/** The documents by the chain key their checkpoint signs, and the verdicts on those that name none. */
export function groupAnchorDocuments(documents: readonly AnchorDocumentInput[] | undefined): {
  byChain: Map<string, AnchorDocumentInput[]>;
  unreadable: AnchorVerdict[];
} {
  const byChain = new Map<string, AnchorDocumentInput[]>();
  const unreadable: AnchorVerdict[] = [];
  for (const d of documents ?? []) {
    const chainKey = anchorDocumentChainKey(d);
    if (chainKey === null) {
      const v = unreadableAnchorVerdict(d);
      if (v !== null) unreadable.push(v);
      continue;
    }
    const list = byChain.get(chainKey) ?? [];
    list.push(d);
    byChain.set(chainKey, list);
  }
  return { byChain, unreadable };
}

/**
 * Throw `TypeError` on a `checkpoints` option that is not an array of
 * `GET /v1/audit-vault/checkpoints` pages; return their rows by the chain
 * they are filed under, each named by page and row.
 */
export function readCheckpointPages(fn: string, value: unknown): Map<string, Array<{ row: VaultCheckpointRow; source: string }>> | null {
  if (value === undefined) return null;
  if (!Array.isArray(value)) throw new TypeError(`${fn}: checkpoints must be an array of GET /v1/audit-vault/checkpoints pages ({ data: [...] }).`);
  const out = new Map<string, Array<{ row: VaultCheckpointRow; source: string }>>();
  (value as unknown[]).forEach((page, i) => {
    const p = page as VaultCheckpointsPage | null;
    if (p === null || typeof p !== 'object' || !Array.isArray(p.data)) {
      throw new TypeError(`${fn}: checkpoints[${i}] is not a GET /v1/audit-vault/checkpoints page ({ data: [...] }).`);
    }
    p.data.forEach((row, j) => {
      if (row === null || typeof row !== 'object') throw new TypeError(`${fn}: checkpoints[${i}].data[${j}] is not an object.`);
      const key = typeof row.recordId === 'string' ? row.recordId.toLowerCase() : '';
      const list = out.get(key) ?? [];
      list.push({ row, source: `checkpoints[${i}].data[${j}]${typeof row.id === 'string' ? ` (${row.id})` : ''}` });
      out.set(key, list);
    });
  });
  return out;
}

/**
 * The acknowledgements a platform-ops chain the walk holds whole carries: each
 * RESTORE_EPOCH entry that verified with its link (`verified`), or whose
 * signature this host refused (`uncomputable`).
 */
export function platformOpsAcknowledgements(rows: readonly ExportPageRow[], result: VerifyExportResult): RewindAcknowledgement[] {
  const outcome = new Map(result.entries.map((r) => [r.position, r]));
  const out: RewindAcknowledgement[] = [];
  for (const row of rows) {
    if (row.entryType !== 'RESTORE_EPOCH' || row.signingKeyId == null || typeof row.coseSign1 !== 'string' || !Number.isSafeInteger(row.chainPosition)) continue;
    const r = outcome.get(row.chainPosition as number);
    if (r === undefined) continue;
    const state = r.valid && r.signature === 'ok' ? 'verified' : r.code === 'CHAIN_UNSUPPORTED_ALGORITHM' ? 'uncomputable' : null;
    if (state === null) continue;
    const ack = rewindAcknowledgementOf(Buffer.from(row.coseSign1, 'base64'), typeof row.id === 'string' ? row.id : null, state, true);
    if (ack !== null) out.push(ack);
  }
  return out;
}

/** The verdict on a document of a chain the walk does not hold. */
export function chainNotHeldVerdict(chainKey: string, d: AnchorDocumentInput, what: string): AnchorVerdict & { chainKey: string } {
  return {
    chainKey,
    kind: 'not_comparable',
    reason: 'chain_not_held',
    source: d.source,
    ...(d.objectKey !== undefined ? { objectKey: d.objectKey } : {}),
    position: null,
    iat: null,
    keyId: null,
    unsignedDisagreements: [],
    detail: `${d.source}: a checkpoint of chain ${chainKey}, which this walk does not hold. ${what}`,
  };
}

/** Put the walk's anchor report together from each chain's comparison and the documents no chain took. */
export function walkAnchorsReport(input: {
  given: boolean;
  judgedThroughIat: number | null;
  judgedThroughSource: WalkAnchorsReport['judgedThroughSource'];
  acknowledgements: WalkAcknowledgements;
  verdicts: Array<AnchorVerdict & { chainKey: string | null }>;
}): WalkAnchorsReport {
  const counts = { agree: 0, disagree: 0, accounted: 0, notComparable: 0 };
  for (const v of input.verdicts) {
    if (v.kind === 'agree') counts.agree++;
    else if (v.kind === 'disagree') counts.disagree++;
    else if (v.kind === 'accounted') counts.accounted++;
    else counts.notComparable++;
  }
  const applied = counts.agree + counts.disagree + counts.accounted > 0
    || input.verdicts.some((v) => v.kind === 'not_comparable' && v.reason === 'unsupported_algorithm');
  return {
    applicability: !input.given ? 'skipped_no_input' : applied ? 'applied' : 'not_checked',
    judgedThroughIat: input.judgedThroughIat,
    judgedThroughSource: input.judgedThroughSource,
    acknowledgements: input.acknowledgements,
    verdicts: input.verdicts,
    counts,
  };
}
