import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyAuditExport } from '../audit-export.js';
import type { RecordAuditExportInput } from '../audit-export.js';

/**
 * Pass-2 wire parity.
 *
 * The export wire now carries `actorOidcSynthesized` per entry,
 * `signingKeyWindows` in exportMetadata, and the denormalized row `payload`.
 * verify-core flips all three formerly dump-only checks (`oidc_actor`,
 * `key_temporal`, and `payload_binding`) to `applied` on the export
 * path when those inputs are present.
 *
 * The corpus is real Server output (`testdata/conformance/export/valid.json`);
 * these assertions catch backslide either if verify-core stops reading the
 * fields or if the Server stops emitting them.
 */

const HERE = import.meta.dirname;
const EXPORT_DIR = join(HERE, '..', '..', 'testdata', 'conformance', 'export');

function loadValid(): RecordAuditExportInput {
  return JSON.parse(readFileSync(join(EXPORT_DIR, 'valid.json'), 'utf8')) as RecordAuditExportInput;
}

function loadOobKeys(): Record<string, string> {
  return JSON.parse(readFileSync(join(EXPORT_DIR, 'keys-oob.json'), 'utf8')) as Record<string, string>;
}

describe('export-path optional checks (Pass-2 wire parity)', () => {
  it('oidc_actor, key_temporal, and payload_binding all flip to applied on a real export', () => {
    const result = verifyAuditExport(loadValid());
    expect(result.valid).toBe(true);
    expect(result.optionalChecks.oidc_actor).toBe('applied');
    expect(result.optionalChecks.key_temporal).toBe('applied');
    expect(result.optionalChecks.payload_binding).toBe('applied');
  });

  it('surfaces verificationGuide.unsignedFields as unsignedProjectionFields', () => {
    const base = loadValid();

    // The real Server ships the guidance on every export; the verifier echoes
    // it verbatim so a caller can warn that a PASS doesn't vouch for the
    // unsigned display labels.
    const real = verifyAuditExport(base);
    expect(real.valid).toBe(true);
    expect(real.unsignedProjectionFields).toEqual(base.verificationGuide?.unsignedFields ?? []);
    expect(real.unsignedProjectionFields.length).toBeGreaterThan(0);

    // An export without the guidance (older Servers) reports an empty list.
    const withoutGuide: RecordAuditExportInput = { ...base };
    delete withoutGuide.verificationGuide;
    expect(verifyAuditExport(withoutGuide).unsignedProjectionFields).toEqual([]);
  });

  it('still applies the checks when supplied keys override the embedded set', () => {
    // resolveKeys must carry the signingKeyWindows window onto the supplied key
    // override too, otherwise key_temporal silently degrades to skipped_no_input
    // the moment an auditor supplies their own keys.
    const result = verifyAuditExport(loadValid(), { publicKeys: loadOobKeys() });
    expect(result.valid).toBe(true);
    expect(result.optionalChecks.key_temporal).toBe('applied');
    expect(result.optionalChecks.oidc_actor).toBe('applied');
    expect(result.keyProvenance.supplied).toBeGreaterThan(0);
  });

  it('legacy exports without the new fields keep all three optional checks skipped', () => {
    // Strip the wire fields a pre-v0.26 export would lack. The chain still
    // verifies (always-run checks are unchanged); the optional checks must NOT
    // flip to applied; otherwise older exports would silently fail the new
    // dump-only checks they were never expected to satisfy.
    const exp = loadValid();
    delete exp.exportMetadata.signingKeyWindows;
    for (const entry of exp.entries) {
      const e = entry as Record<string, unknown>;
      delete e.createdAt;
      delete e.actorOidcIss;
      delete e.actorOidcSub;
      delete e.actorOidcSynthesized;
      // A pre-binding export carries no row payload/entryType for the verifier
      // to cross-check, so payload_binding must stay skipped (never applied to
      // an export that predates those wire fields).
      delete e.payload;
      delete e.entryType;
      delete e.recordId;
    }
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(true);
    expect(result.optionalChecks.oidc_actor).toBe('skipped_no_input');
    expect(result.optionalChecks.key_temporal).toBe('skipped_no_input');
    expect(result.optionalChecks.payload_binding).toBe('skipped_no_input');
  });

  it('catches the dump-only OIDC mismatch on the export path when the wire carries it', () => {
    // synthesized=true with iss/sub that DON'T match the signed predicate's
    // on_behalf_of.oidc → CHAIN_OIDC_ACTOR_MISMATCH. Hand-tampered (the API
    // corpus generator doesn't ship this vector yet).
    const exp = loadValid();
    const target = exp.entries[0] as Record<string, unknown>;
    target.actorOidcSynthesized = true;
    target.actorOidcIss = 'https://attacker.example.com';
    target.actorOidcSub = 'spoofed-user';
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.code).toBe('CHAIN_OIDC_ACTOR_MISMATCH');
    expect(result.optionalChecks.oidc_actor).toBe('applied');
  });

  // the two directions carry different codes. Both used to report
  // CHAIN_KEY_EXPIRED, which sent a consumer investigating rotation when the
  // real condition was a backdated entry or clock skew.
  it('holds the synthesized flag itself to the signed on_behalf_of', () => {
    // The flag set, with the pair left null, on an entry that signs no
    // on_behalf_of: nothing in the pair disagrees, and the flag does.
    const exp = loadValid();
    const first = exp.entries[0] as Record<string, unknown>;
    first.actorOidcSynthesized = true;
    first.actorOidcIss = null;
    first.actorOidcSub = null;
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.code).toBe('CHAIN_OIDC_ACTOR_MISMATCH');
    expect(JSON.stringify(result.brokenAt)).toMatch(/signs no predicate\.on_behalf_of/);
  });

  it('reports CHAIN_KEY_NOT_YET_ACTIVE when entries predate key activation', () => {
    const exp = loadValid();
    const [keyId] = Object.keys(exp.exportMetadata.signingKeyWindows ?? {});
    if (!keyId) throw new Error('fixture must carry signingKeyWindows');
    exp.exportMetadata.signingKeyWindows = {
      [keyId]: { activatedAt: '2099-01-01T00:00:00Z', retiredAt: null },
    };
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.code).toBe('CHAIN_KEY_NOT_YET_ACTIVE');
    expect(result.brokenAt?.detail).toContain('predates key');
    expect(result.optionalChecks.key_temporal).toBe('applied');
  });

  it('reports CHAIN_KEY_EXPIRED when entries postdate key retirement', () => {
    const exp = loadValid();
    const [keyId] = Object.keys(exp.exportMetadata.signingKeyWindows ?? {});
    if (!keyId) throw new Error('fixture must carry signingKeyWindows');
    exp.exportMetadata.signingKeyWindows = {
      [keyId]: { activatedAt: '2000-01-01T00:00:00Z', retiredAt: '2000-01-02T00:00:00Z' },
    };
    const result = verifyAuditExport(exp);
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.code).toBe('CHAIN_KEY_EXPIRED');
    expect(result.brokenAt?.detail).toContain('postdates key');
    expect(result.optionalChecks.key_temporal).toBe('applied');
  });
});
