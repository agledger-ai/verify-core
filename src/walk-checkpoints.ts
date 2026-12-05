/**
 * The signed checkpoints `GET /v1/audit-vault/checkpoints` lists, held to the
 * chains a page walk holds.
 *
 * A page walk carries no checkpoint, so the last position it holds of a
 * chain is held there by the page content alone. Each listed checkpoint is a
 * Server-signed vault checkpoint over one chain: its signed claim names the
 * chain (by subject), a position, the count and range 1 to that position,
 * and the payloadHash of the entry there. A listed checkpoint whose envelope
 * verifies, at a position the walk holds with that payloadHash, holds the
 * chain to that position: entries 1 through it are the chain's, linked to
 * the signed tip. One at the last position the walk holds holds the chain's
 * end there.
 */
import type { KeyRegistry } from './chain.js';
import { decodeSignedClaim } from './claim.js';
import { verifyExportCheckpoint, type ExportCheckpointInput } from './export-evidence.js';
import type { FailureCode } from './failures.js';
import { entryRun, sha256Hex } from './primitives.js';

/** One row of `GET /v1/audit-vault/checkpoints` (`data[]`). */
export interface VaultCheckpointRow {
  id?: string;
  /** The chain the checkpoint is filed under: a record id, a schema chain's checkpoint key, or the platform-ops key. */
  recordId?: string;
  /** `record`, `schema` or `admin` (the platform-ops chain). Unsigned; the signed subject names the chain. */
  chain?: string;
  chainPosition?: number;
  /** Hex sha256: the payloadHash of the entry at `chainPosition`, which the envelope signs as `chain_tip_hash`. */
  payloadHash?: string;
  /** Base64 COSE_Sign1 over the vault-checkpoint in-toto Statement. */
  coseSign1?: string;
  signingKeyId?: string | null;
  createdAt?: string;
}

/** One page of `GET /v1/audit-vault/checkpoints`. */
export interface VaultCheckpointsPage {
  data: VaultCheckpointRow[];
  /** The sweep's cadence and last run. Unsigned; not read. */
  checkpointing?: Record<string, unknown>;
  total?: number;
  hasMore?: boolean;
  nextCursor?: string | null;
}

/** What one listed checkpoint showed against the chain the walk holds. */
export interface ListedCheckpointOutcome {
  id: string | null;
  position: number | null;
  /** Where it was read: the input's index and the row's, or the name the caller gave. */
  source: string;
  /**
   * `agrees`: its envelope verifies and the entry the walk holds at its
   * position has the payloadHash it signs. `disagrees`: a failure on the
   * chain (its envelope fails, or the walk's entries disagree with it).
   * `unchecked`: its signature is under an algorithm this host cannot
   * compute, so it neither agrees nor disagrees (the chain reads
   * `unverifiable`). `not_comparable`: it verifies and signs a position
   * outside what the walk holds or can judge. `not_evidence`: unsigned,
   * signed by a key a distrusted-key entry sets aside, or not a checkpoint
   * row.
   */
  outcome: 'agrees' | 'disagrees' | 'unchecked' | 'not_comparable' | 'not_evidence';
  detail: string;
}

/** How far a chain the walk holds is held, and by what. */
export interface ChainHeldTo {
  /** The last position the walk holds of the chain. */
  position: number;
  /**
   * `signed_checkpoint`: a listed checkpoint that verifies signs the entry
   * at that position. `page_content`: the pages alone hold it there.
   */
  by: 'page_content' | 'signed_checkpoint';
  /** The highest listed checkpoint that agrees with the walk, or null with none. */
  checkpoint: { id: string | null; position: number; source: string } | null;
  /** Every listed checkpoint filed under the chain, in the order given. */
  checkpoints: ListedCheckpointOutcome[];
  detail: string;
}

/** The run of the chain the walk holds, and what is known of its end. */
export interface ListedCheckpointView {
  firstHeld: number;
  lastHeld: number;
  /** The walk establishes the chain's tip (a walk read to its end, with no `to` bound). */
  tipEstablished: boolean;
  /** The latest signed iat judged (the walk's read time less one second), or null. */
  judgedThroughIat: number | null;
  /**
   * Whether `judgedThroughIat` comes from a read time the caller gave. A
   * checkpoint above the last position held that is set aside on the pages'
   * own unsigned read time, or on none, holds the verdict at best
   * `unanchored` (`capped`).
   */
  readTimeGiven?: boolean;
}

export interface ListedCheckpointFinding {
  position: number;
  code: FailureCode;
  detail: string;
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * Hold the listed checkpoints filed under one chain to the entries the walk
 * holds of it. Each is verified as the checkpoint a record export embeds is
 * (its claim against its row, unsigned-after-signing, its key and the trust
 * walk, its signature, the key window at its signed iat), then compared with
 * the entry at its position.
 */
export function judgeListedCheckpoints(
  chainKey: string,
  listed: ReadonlyArray<{ row: VaultCheckpointRow; source: string }>,
  entries: ReadonlyArray<{ chainPosition: number; payloadHash: unknown }>,
  keys: KeyRegistry,
  signingSince: string | null,
  view: ListedCheckpointView,
): { heldTo: ChainHeldTo; findings: ListedCheckpointFinding[]; capped: string[] } {
  const findings: ListedCheckpointFinding[] = [];
  const capped: string[] = [];
  const outcomes: ListedCheckpointOutcome[] = [];
  const byPosition = new Map(entries.map((e) => [e.chainPosition, e.payloadHash]));
  let best: { id: string | null; position: number; source: string } | null = null;
  for (const { row, source } of listed) {
    const id = typeof row.id === 'string' ? row.id : null;
    const P = Number.isSafeInteger(row.chainPosition) && (row.chainPosition as number) >= 1 ? row.chainPosition as number : null;
    const out = (outcome: ListedCheckpointOutcome['outcome'], detail: string): void => {
      outcomes.push({ id, position: P, source, outcome, detail: `${source}: ${detail}` });
    };
    const tip = typeof row.payloadHash === 'string' ? row.payloadHash.toLowerCase() : '';
    if (P === null || !HEX64.test(tip) || typeof row.coseSign1 !== 'string') {
      out('not_evidence', 'not a checkpoint row { id, recordId, chainPosition, payloadHash, coseSign1, signingKeyId, createdAt }.');
      continue;
    }
    const cp: ExportCheckpointInput = {
      ...(id !== null ? { id } : {}),
      chainPosition: P,
      chainTipHash: `sha256:${tip}`,
      signingKeyId: row.signingKeyId ?? null,
      createdAt: typeof row.createdAt === 'string' ? row.createdAt : '',
      coseSign1: row.coseSign1,
    };
    // The envelope on its own: the entry it is checked against is the one it names.
    const envelope = verifyExportCheckpoint(chainKey, { checkpoint: cp }, [{ chainPosition: P, payloadHash: tip }], keys, signingSince);
    if (envelope.finding !== undefined) {
      findings.push({ position: P, code: envelope.finding.code, detail: `Listed checkpoint ${source}: ${envelope.finding.detail}` });
      out(envelope.finding.code === 'CHAIN_UNSUPPORTED_ALGORITHM' ? 'unchecked' : 'disagrees', envelope.finding.detail);
      continue;
    }
    if (envelope.report.state === 'unsigned') {
      out('not_evidence', `the checkpoint at position ${P} is unsigned (written before signing began), which anyone who can read the chain tip can make.`);
      continue;
    }
    if (envelope.report.state !== 'verified') {
      out('not_evidence', `the checkpoint at position ${P} is signed by a key distrustedKeys sets aside at its write time, so it counts for nothing.`);
      continue;
    }
    if (P < view.firstHeld) {
      out('not_comparable', `the checkpoint signs position ${P}, below position ${view.firstHeld}, the first the walk holds of this chain.`);
      continue;
    }
    if (P <= view.lastHeld) {
      const held = byPosition.get(P);
      if (held === undefined) {
        const detail = `the checkpoint signs position ${P} and the walk holds no entry there.`;
        findings.push({ position: P, code: 'CHECKPOINT_ROW_MISSING', detail: `Listed checkpoint ${source}: ${detail}` });
        out('disagrees', detail);
      } else if (held !== tip) {
        const detail = `the checkpoint signs tip sha256:${tip} at position ${P}, and the entry the walk holds there has payloadHash ${JSON.stringify(held)}: the chain was written again at or below position ${P}.`;
        findings.push({ position: P, code: 'CHECKPOINT_HASH_MISMATCH', detail: `Listed checkpoint ${source}: ${detail}` });
        out('disagrees', detail);
      } else {
        out('agrees', `the checkpoint signs position ${P} with the payloadHash of the entry the walk holds there.`);
        if (best === null || P > best.position) best = { id, position: P, source };
      }
      continue;
    }
    // Above the last position held.
    const iat = decodeSignedClaim(Buffer.from(row.coseSign1, 'base64'))?.iat ?? null;
    if (!view.tipEstablished) {
      out('not_comparable', `the checkpoint signs position ${P}, above position ${view.lastHeld}, the last the walk holds of this chain; the walk holds the chain in part, so entries above it are not in the walk.`);
    } else if (view.judgedThroughIat === null) {
      out('not_comparable', `the checkpoint signs position ${P}, above position ${view.lastHeld}, the last the walk holds, and no read time is known, so entries written after the walk cannot be told from a cut, and the verdict reads at best not anchored. Give the time the last page was read as exportDate to judge it.`);
      capped.push(`Listed checkpoint ${source} signs position ${P}, above position ${view.lastHeld}, the last the walk holds of chain ${chainKey}, and no read time is known. Give the time the last page was read as exportDate to judge it.`);
    } else if (iat === null || iat > view.judgedThroughIat) {
      if (view.readTimeGiven === true) {
        out('not_comparable', `the checkpoint signs position ${P} at iat ${String(iat)}, after ${view.judgedThroughIat}, the latest iat judged against the walk; it may cover entries written since.`);
      } else {
        out('not_comparable', `the checkpoint signs position ${P}, above position ${view.lastHeld}, the last the walk holds, at iat ${String(iat)}, after ${view.judgedThroughIat}, the latest iat judged against the read time the pages state, which is unsigned: it is either entries written after the walk or a cut, and the verdict reads at best not anchored. Give the time the last page was read as exportDate to judge it.`);
        capped.push(`Listed checkpoint ${source} signs position ${P}, above position ${view.lastHeld}, the last the walk holds of chain ${chainKey}, after the read time the pages state, which is unsigned. Give the time the last page was read as exportDate to judge it.`);
      }
    } else {
      const detail = `the checkpoint signs position ${P} at iat ${iat}, before the walk was read, and the last entry the walk holds is at ${view.lastHeld}: ${entryRun(view.lastHeld + 1, P, 'were')} cut.`;
      findings.push({ position: view.lastHeld + 1, code: 'CHECKPOINT_ROW_MISSING', detail: `Listed checkpoint ${source}: ${detail}` });
      out('disagrees', detail);
    }
  }
  const atTip = best !== null && best.position === view.lastHeld;
  const heldTo: ChainHeldTo = {
    position: view.lastHeld,
    by: atTip ? 'signed_checkpoint' : 'page_content',
    checkpoint: best,
    checkpoints: outcomes,
    detail: atTip
      ? `Held to position ${view.lastHeld} by signed checkpoint ${best?.source ?? ''}${view.firstHeld === 1 ? `: the chain is whole through position ${view.lastHeld}` : ''}.`
      : best !== null
        ? `Held to position ${best.position} by signed checkpoint ${best.source}, and from there to position ${view.lastHeld} by the page content.`
        : `Held to position ${view.lastHeld} by the page content.`,
  };
  return { heldTo, findings, capped };
}

/** The sha256 of each listed envelope, for the anchor comparison's `same_bytes`. */
export function listedEnvelopeShas(listed: ReadonlyArray<{ row: VaultCheckpointRow }>): Array<{ chainPosition: number; coseSign1Sha256: string }> {
  return listed.flatMap(({ row }) => (typeof row.coseSign1 === 'string' && Number.isSafeInteger(row.chainPosition)
    ? [{ chainPosition: row.chainPosition as number, coseSign1Sha256: sha256Hex(Buffer.from(row.coseSign1, 'base64')) }]
    : []));
}
