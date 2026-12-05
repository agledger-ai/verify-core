/**
 * Acknowledgements of lost history a caller gives beside an artifact that
 * does not carry them: an org admin's export walk leaves out the
 * platform-ops chain whose RESTORE_EPOCH entries they are, so a genuine
 * acknowledged rewind would read as a cut there.
 *
 * Each acknowledgement is a platform-ops RESTORE_EPOCH entry, verified from
 * its own signed envelope as an export's `checkpointEvidence.acknowledgedRewinds`
 * are (`verifyRewindAcknowledgements`): only its signed `coveredFindings`
 * are read, and its link in the platform-ops chain is established only by a
 * dump of that chain.
 */
import type { AcknowledgedRewindInput } from './anchors.js';
import { PLATFORM_OPS_CHAIN_KEY } from './history-seal.js';

/**
 * Where acknowledgements can be read from, each a parsed JSON document:
 * - a record export (`GET /v1/records/{id}/audit-export`), read at
 *   `exportMetadata.checkpointEvidence.acknowledgedRewinds`;
 * - a page of a walk of `GET /v1/audit-vault/export` under a platform key,
 *   read as the RESTORE_EPOCH rows of its platform-ops chain;
 * - an array of `acknowledgedRewinds` items, or one item, or an object
 *   carrying `acknowledgedRewinds`.
 */
export type AcknowledgementSource = unknown;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isItem(value: unknown): value is AcknowledgedRewindInput {
  return isRecord(value) && typeof value['coseSign1'] === 'string' && 'chainPosition' in value && 'entryId' in value;
}

/**
 * The acknowledgement items the sources hold, each once (by entryId), with
 * where each came from. Throws `TypeError` on a source that is none of the
 * forms {@link AcknowledgementSource} lists, naming why.
 */
export function readAcknowledgementSources(fn: string, sources: unknown): Array<{ item: AcknowledgedRewindInput; source: string }> {
  if (sources === undefined) return [];
  if (!Array.isArray(sources)) throw new TypeError(`${fn}: acknowledgements must be an array of sources (record exports, bulk export pages, or acknowledgedRewinds items).`);
  const out: Array<{ item: AcknowledgedRewindInput; source: string }> = [];
  const seen = new Set<string>();
  const add = (item: AcknowledgedRewindInput, source: string): void => {
    const id = typeof item.entryId === 'string' ? item.entryId.toLowerCase() : null;
    if (id !== null) {
      if (seen.has(id)) return;
      seen.add(id);
    }
    out.push({ item, source });
  };
  (sources as unknown[]).forEach((src, i) => {
    const where = `acknowledgements[${i}]`;
    if (Array.isArray(src)) {
      src.forEach((item: unknown, j) => {
        if (!isItem(item)) throw new TypeError(`${fn}: ${where}[${j}] is not an acknowledgedRewinds item { entryId, chainPosition, createdAt, signingKeyId, coseSign1 }.`);
        add(item, `${where}[${j}]`);
      });
      return;
    }
    if (!isRecord(src)) throw new TypeError(`${fn}: ${where} is not a JSON object or array.`);
    if (isItem(src)) {
      add(src, where);
      return;
    }
    if ('blocked' in src && 'openFindings' in src) {
      throw new TypeError(`${fn}: ${where} is a GET /v1/admin/vault/rewind response, which reports the rewind state and carries no signed RESTORE_EPOCH entry. Give a record export whose checkpointEvidence lists the acknowledgement (GET /v1/records/{id}/audit-export, for a record the rewind covers), or the pages of a bulk export walk under a platform key, which hold the platform-ops chain.`);
    }
    if (isRecord(src['exportMetadata']) && Array.isArray(src['entries'])) {
      const evidence = src['exportMetadata']['checkpointEvidence'];
      const list = isRecord(evidence) ? evidence['acknowledgedRewinds'] : undefined;
      if (list === undefined || list === null) return;
      if (!Array.isArray(list)) throw new TypeError(`${fn}: ${where}.exportMetadata.checkpointEvidence.acknowledgedRewinds is not an array.`);
      list.forEach((item: unknown, j) => {
        if (!isItem(item)) throw new TypeError(`${fn}: ${where}.exportMetadata.checkpointEvidence.acknowledgedRewinds[${j}] is not an acknowledgedRewinds item.`);
        add(item, `${where} acknowledgedRewinds[${j}]`);
      });
      return;
    }
    if (Array.isArray(src['data']) && isRecord(src['chainMetadata'])) {
      (src['data'] as unknown[]).forEach((row, j) => {
        if (!isRecord(row) || row['entryType'] !== 'RESTORE_EPOCH' || row['recordId'] !== PLATFORM_OPS_CHAIN_KEY) return;
        add({
          entryId: row['id'] as string,
          chainPosition: row['chainPosition'] as number,
          createdAt: row['createdAt'] as string,
          signingKeyId: (row['signingKeyId'] ?? null) as string | null,
          coseSign1: row['coseSign1'] as string,
          coveredRanges: [],
        }, `${where} data[${j}]`);
      });
      return;
    }
    if (Array.isArray(src['acknowledgedRewinds'])) {
      (src['acknowledgedRewinds'] as unknown[]).forEach((item, j) => {
        if (!isItem(item)) throw new TypeError(`${fn}: ${where}.acknowledgedRewinds[${j}] is not an acknowledgedRewinds item.`);
        add(item, `${where} acknowledgedRewinds[${j}]`);
      });
      return;
    }
    throw new TypeError(`${fn}: ${where} is not a record export, a bulk export page, or acknowledgedRewinds items.`);
  });
  return out;
}
