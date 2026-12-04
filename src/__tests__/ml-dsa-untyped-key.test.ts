import { describe, expect, it, vi } from 'vitest';

/**
 * Node.js 24.5 loads an ML-DSA public key without reporting its type
 * (`asymmetricKeyType` is undefined), where 24.0 to 24.4 refuse the load.
 * Both are a runtime that does not compute ML-DSA: a genuine record reads
 * `unverifiable`, never `failed`, and an altered one still reads `failed`.
 */
const shape = vi.hoisted(() => ({ current: 'untyped' as 'untyped' | 'throws' }));

vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const ML_DSA_OID_PREFIX = Buffer.from('300b06096086480165030403', 'hex');
  const isMlDsa = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    return key instanceof Uint8Array && Buffer.from(key).subarray(4, 16).equals(ML_DSA_OID_PREFIX);
  };
  return {
    ...actual,
    default: actual,
    createPublicKey: (input: unknown) => {
      if (isMlDsa(input)) {
        if (shape.current === 'throws') throw new Error('Failed to read asymmetric key');
        return { type: 'public', asymmetricKeyType: undefined, asymmetricKeyDetails: {} };
      }
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { verifyAuditExport } = await import('../audit-export.js');
const { uncomputableNote } = await import('../primitives.js');
const { sealed } = await import('./history-seal-fixtures.js');

const pinSets = (b: ReturnType<typeof sealed>): Record<string, string[]> => ({
  current: [`sha256:${b.pq.digest}`],
  old: [`sha256:${b.classical.digest}`],
  both: [`sha256:${b.pq.digest}`, `sha256:${b.classical.digest}`],
  none: [],
});

const readings = (current: 'untyped' | 'throws', alter: boolean): string[] => {
  shape.current = current;
  const out: string[] = [];
  for (const omitChain of [false, true]) {
    const b = sealed({ pqAlg: 'ML-DSA-87', omitChain });
    const exp = structuredClone(b.exp);
    if (alter) exp.entries.at(-1)!.payload = { altered: true };
    for (const [name, anchors] of Object.entries(pinSets(b))) {
      const r = verifyAuditExport(structuredClone(exp), anchors.length > 0 ? { trustAnchors: anchors } : {});
      out.push(`${omitChain} ${name} ${r.verdict} ${r.brokenAt?.code ?? ''} ${JSON.stringify(r.uncomputable.algorithms)}`);
    }
  }
  return out;
};

describe('a runtime that loads an ML-DSA key without typing it', () => {
  it('reads every pin setting exactly as a runtime that refuses the load', () => {
    expect(readings('untyped', false)).toEqual(readings('throws', false));
    expect(readings('untyped', true)).toEqual(readings('throws', true));
  });

  it('reads sealed history under the current pin as unverifiable, not failed', () => {
    shape.current = 'untyped';
    const b = sealed({ pqAlg: 'ML-DSA-87' });
    const r = verifyAuditExport(structuredClone(b.exp), { trustAnchors: [`sha256:${b.pq.digest}`] });
    expect(r.verdict).toBe('unverifiable');
    expect(r.uncomputable.algorithms).toContainEqual({ algorithm: 'ML-DSA-87', cause: 'host' });
  });

  it('still reads an altered record as failed under every pin setting, with the upgrade advice', () => {
    for (const line of readings('untyped', true)) expect(line).toMatch(/ failed /);
    shape.current = 'untyped';
    const b = sealed({ pqAlg: 'ML-DSA-87' });
    const exp = structuredClone(b.exp);
    exp.entries.at(-1)!.payload = { altered: true };
    const r = verifyAuditExport(exp, { trustAnchors: [`sha256:${b.pq.digest}`] });
    expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(uncomputableNote(r.uncomputable)).toMatch(/Node\.js computes it from 24\.6\.0/);
  });
});
