/**
 * What an export's `checkpointEvidence` block says beside its checkpoint,
 * held to the export itself and to the anchor bucket: the coverage fields
 * against the entries the export carries, the acknowledgements of lost
 * history it lists, and anchor documents the caller supplies against the
 * chain.
 */
import type { CheckApplicability, KeyRegistry } from './chain.js';
import {
  compareCheckpointAnchors,
  verifyRewindAcknowledgements,
  type AcknowledgementReport,
  type AnchorChainView,
  type AnchorComparison,
  type AnchorDocumentInput,
  type RewindAcknowledgement,
} from './anchors.js';
import type { FailureCode } from './failures.js';
import { entryRun, sha256Hex } from './primitives.js';

export interface ExportEvidenceFinding {
  position: number;
  code: FailureCode;
  detail: string;
}

/** How the coverage fields of `checkpointEvidence` stand against the entries. */
export interface CheckpointCoverageReport {
  /** `applied` when the block states at least one coverage field, `skipped_no_input` otherwise. */
  applicability: CheckApplicability;
  /** The fields that were held to the entries and the embedded checkpoint. */
  checked: string[];
}

/** The export's anchors: the comparison, and where the embedded checkpoint stands in the bucket. */
export interface ExportAnchorsReport extends AnchorComparison {
  /**
   * Whether a supplied document holds the embedded checkpoint. `same_bytes`:
   * a document at its position carries the same envelope
   * (`coseSign1Sha256`). `same_tip`: one carries a checkpoint re-signed over
   * the same tip, as after a restore. `absent`: documents were supplied and
   * none is at that position (`checkpointEvidence.anchor.pending` says when it
   * has not landed yet). Null with no documents or no embedded checkpoint.
   */
  embeddedCheckpoint: {
    position: number;
    /** `checkpointEvidence.anchor.objectKey`, the Server's unsigned hint of where it lies. */
    objectKey: string | null;
    found: 'same_bytes' | 'same_tip' | 'absent';
    source: string | null;
  } | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Hold `lastEntryPosition`, `coveredThroughPosition`, `coverage`,
 * `uncoveredFromPosition` and `uncoveredEntries` to the entries the export
 * carries and the checkpoint it embeds, by the rule the Server computes them
 * with. Each is checked only when the block states it. A stated last position
 * above the last entry carried is CHAIN_POSITION_GAP (entries were cut);
 * every other disagreement is CHECKPOINT_COVERAGE_MISMATCH.
 */
export function verifyCheckpointCoverage(
  evidence: unknown,
  positions: readonly number[],
): { report: CheckpointCoverageReport; finding?: ExportEvidenceFinding } {
  const report: CheckpointCoverageReport = { applicability: 'skipped_no_input', checked: [] };
  if (!isRecord(evidence)) return { report };
  const held = positions.length === 0 ? null : Math.max(...positions);
  const cp = isRecord(evidence['checkpoint']) ? evidence['checkpoint'] : null;
  const cpAt = cp !== null && Number.isSafeInteger(cp['chainPosition']) ? cp['chainPosition'] as number : null;
  // The Server's coverage rule, from the embedded checkpoint and the last entry.
  const expected: Record<string, unknown> = { lastEntryPosition: held, coveredThroughPosition: cpAt };
  if (cpAt === null) {
    Object.assign(expected, { coverage: 'no_checkpoint', uncoveredFromPosition: held === null ? null : 1, uncoveredEntries: held ?? 0 });
  } else if (held === null || cpAt > held) {
    Object.assign(expected, { coverage: 'chain_short_of_checkpoint', uncoveredFromPosition: null, uncoveredEntries: 0 });
  } else if (cpAt === held) {
    Object.assign(expected, { coverage: 'tip_covered', uncoveredFromPosition: null, uncoveredEntries: 0 });
  } else {
    Object.assign(expected, { coverage: 'tip_uncovered', uncoveredFromPosition: cpAt + 1, uncoveredEntries: held - cpAt });
  }
  const differs: string[] = [];
  for (const [field, want] of Object.entries(expected)) {
    if (!(field in evidence)) continue;
    report.checked.push(field);
    if (evidence[field] !== want) differs.push(`${field} ${JSON.stringify(evidence[field])} where the export's entries and checkpoint give ${JSON.stringify(want)}`);
  }
  if (report.checked.length > 0) report.applicability = 'applied';
  const stated = evidence['lastEntryPosition'];
  if (typeof stated === 'number' && Number.isSafeInteger(stated) && stated > (held ?? 0)) {
    return {
      report,
      finding: {
        position: (held ?? 0) + 1,
        code: 'CHAIN_POSITION_GAP',
        detail: `checkpointEvidence.lastEntryPosition is ${stated} and the last entry the export carries is at ${held ?? 'no position'}: ${entryRun((held ?? 0) + 1, stated, 'were')} cut from the export.`,
      },
    };
  }
  if (differs.length > 0) {
    return { report, finding: { position: 0, code: 'CHECKPOINT_COVERAGE_MISMATCH', detail: `checkpointEvidence states ${differs.join('; ')}.` } };
  }
  return { report };
}

/**
 * What a page walk adds to one chain's anchor comparison, where the chain
 * came from pages rather than from a record export.
 */
export interface ExportAnchorsWalkView {
  /** The latest signed iat judged when the evidence block states no `anchorsJudgedThroughIat`; null for none. */
  judgedThroughIat: number | null;
  /** `judgedThroughIat` comes from the caller's read time, and takes precedence over the evidence block's. */
  readTimeGiven?: boolean;
  /** The run the walk holds, when it holds the chain in part. */
  heldInPart?: AnchorChainView['heldInPart'];
  /** Acknowledgements of lost history read beside the export's own (a walk's platform-ops chain). */
  acknowledgements?: readonly RewindAcknowledgement[];
  /** Checkpoint envelopes the walk holds for the chain beside the evidence block's. */
  checkpoints?: AnchorChainView['checkpoints'];
}

/**
 * Verify the acknowledgements `checkpointEvidence.acknowledgedRewinds` lists,
 * then compare the supplied anchor documents with the export's chain, judging
 * only anchors signed at or before `anchorsJudgedThroughIat` (or, on a walk
 * whose block states none, the walk's own judged-through time).
 */
export function verifyExportAnchors(
  chainKey: string,
  evidence: unknown,
  entries: ReadonlyArray<{ chainPosition: number; payloadHash: unknown }>,
  documents: readonly AnchorDocumentInput[] | undefined,
  keys: KeyRegistry,
  signingSince: string | null,
  walk?: ExportAnchorsWalkView,
  caller?: { judgedThroughIat: number },
): { anchors: ExportAnchorsReport; acknowledgedRewinds: AcknowledgementReport; findings: ExportEvidenceFinding[] } {
  const ev = isRecord(evidence) ? evidence : {};
  const acks = verifyRewindAcknowledgements(ev['acknowledgedRewinds'], chainKey, keys, signingSince);
  const stated = ev['anchorsJudgedThroughIat'];
  // The caller's read time first: the block's and the pages' are unsigned.
  const readTimeGiven = caller !== undefined || walk?.readTimeGiven === true;
  const judged = caller !== undefined
    ? caller.judgedThroughIat
    : walk?.readTimeGiven === true
      ? walk.judgedThroughIat
      : typeof stated === 'number' && Number.isSafeInteger(stated) ? stated : walk?.judgedThroughIat ?? null;
  const cp = isRecord(ev['checkpoint']) ? ev['checkpoint'] : null;
  const cpAt = cp !== null && Number.isSafeInteger(cp['chainPosition']) ? cp['chainPosition'] as number : null;
  const cpSha = cp !== null && typeof cp['coseSign1'] === 'string' ? sha256Hex(Buffer.from(cp['coseSign1'], 'base64')) : null;
  const held = entries.length === 0 ? null : Math.max(...entries.map((e) => e.chainPosition));
  const comparison = compareCheckpointAnchors(
    documents ?? [],
    {
      chainKey,
      entries,
      lastEntryPosition: held,
      judgedThroughIat: judged,
      readTimeGiven,
      checkpoints: [...(cpAt !== null && cpSha !== null ? [{ chainPosition: cpAt, coseSign1Sha256: cpSha }] : []), ...(walk?.checkpoints ?? [])],
      ...(walk?.heldInPart !== undefined ? { heldInPart: walk.heldInPart } : {}),
    },
    keys,
    [...acks.acknowledgements, ...(walk?.acknowledgements ?? [])],
  );
  let embedded: ExportAnchorsReport['embeddedCheckpoint'] = null;
  if (cpAt !== null && (documents?.length ?? 0) > 0) {
    const anchor = isRecord(ev['anchor']) ? ev['anchor'] : null;
    const objectKey = anchor !== null && typeof anchor['objectKey'] === 'string' ? anchor['objectKey'] : null;
    const at = comparison.verdicts.filter((v) => v.position === cpAt && v.kind === 'agree');
    const same = at.find((v) => v.kind === 'agree' && v.how === 'same_bytes') ?? at[0];
    embedded = {
      position: cpAt,
      objectKey,
      found: same === undefined ? 'absent' : same.kind === 'agree' ? same.how : 'absent',
      source: same?.source ?? null,
    };
  }
  return {
    anchors: { ...comparison, embeddedCheckpoint: embedded },
    acknowledgedRewinds: acks.report,
    findings: [...acks.findings, ...comparison.findings],
  };
}
