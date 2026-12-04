import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { verifyAuditExport } from '../audit-export.js';
import type { RecordAuditExportInput } from '../audit-export.js';
import { buildAgentKeyRegistry, buildKeyRegistry, verifyChain } from '../chain.js';
import type { NormalizedEntry } from '../chain.js';
import { AGENT_SIGNATURE_CONTEXT, agentJwkThumbprint, agentJwkToSpki, ed25519JwkThumbprint, sha256Hex, verifyAgentSignature } from '../primitives.js';
import type { AgentPublicKeyJwk } from '../primitives.js';

/**
 * Offline agent-signature re-check, and the chain content it runs on.
 *
 * The fixtures under fixtures/live-2.0.0/ are unmodified `/audit-export`
 * responses from a scratch API 2.0.0 instance: a record walked through its
 * whole lifecycle on an API key (entries carry the internal `state` /
 * `previousState` / `newState` beside the display status), the same walk by an
 * agent on an ephemeral cert that signed every request body, a bound and an
 * unbound delegated create, and a delegation chain: a root the cert agent
 * opened naming a second cert agent as performer, and the child that agent
 * delegated under it. `agent-cert-key.json` is the Ed25519 JWK the first agent
 * sent at cert exchange; the second agent's key was not kept.
 * scripts/capture-live-fixtures/capture.mjs drives a Server through this
 * scenario set to re-capture them. The synthetic
 * cases below cover what a live Server will not
 * produce: a sealed agent signature that does not verify.
 */

const HERE = import.meta.dirname;
const LIVE = join(HERE, 'fixtures', 'live-2.0.0');

function loadExport(name: string): RecordAuditExportInput {
  return JSON.parse(readFileSync(join(LIVE, name), 'utf8')) as RecordAuditExportInput;
}

const agentCert = JSON.parse(readFileSync(join(LIVE, 'agent-cert-key.json'), 'utf8')) as {
  certId: string;
  publicKeyThumbprint: string;
  publicKeyJwk: AgentPublicKeyJwk;
};

function jwkOf(key: KeyObject): AgentPublicKeyJwk {
  const { x } = key.export({ format: 'jwk' }) as { x: string };
  return { kty: 'OKP', crv: 'Ed25519', x };
}

describe('live chain content verifies', () => {
  it('a lifecycle signed in both state vocabularies verifies, with the binding check applied', () => {
    const doc = loadExport('export-lifecycle.json');
    // The fixture must actually carry the new keys, or this proves nothing.
    const registerHop = doc.entries[1]!.payload as Record<string, unknown>;
    expect(registerHop['previousState']).toBe('DRAFT');
    expect(registerHop['newState']).toBe('REGISTERED');
    expect(registerHop['previousStatus']).toBe('CREATED');
    expect(registerHop['newStatus']).toBe('CREATED');
    expect((doc.entries[0]!.payload as Record<string, unknown>)['state']).toBe('DRAFT');

    const result = verifyAuditExport(doc);
    expect(result.valid).toBe(true);
    expect(result.verifiedEntries).toBe(9);
    expect(result.optionalChecks.payload_binding).toBe('applied');
    expect(result.agentSignatures).toEqual({ present: 0, verified: 0 });
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });

  it('a rewritten internal state on the registration hop is a binding mismatch', () => {
    const doc = loadExport('export-lifecycle.json');
    (doc.entries[1]!.payload as Record<string, unknown>)['previousState'] = 'REGISTERED';
    const result = verifyAuditExport(doc);
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 2, code: 'CHAIN_PAYLOAD_BINDING_MISMATCH' });
  });
});

describe('agent signature re-check on live exports', () => {
  it('the RFC 7638 thumbprint matches the one the Server recorded for the cert', () => {
    expect(ed25519JwkThumbprint(agentCert.publicKeyJwk)).toBe(agentCert.publicKeyThumbprint);
  });

  it('without agentKeys, sealed agent signatures are counted and reported unchecked', () => {
    const result = verifyAuditExport(loadExport('export-cert-lifecycle.json'));
    expect(result.valid).toBe(true);
    expect(result.agentSignatures.present).toBeGreaterThan(0);
    expect(result.agentSignatures.verified).toBe(0);
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });

  it('takes the key as an agent records it, { certId, publicKeyJwk }, and reads only the JWK', () => {
    const bare = verifyAuditExport(loadExport('export-cert-lifecycle.json'), { agentKeys: [agentCert.publicKeyJwk] });
    const wrapped = verifyAuditExport(loadExport('export-cert-lifecycle.json'), {
      agentKeys: [{ certId: 'any', agentId: 'any', publicKeyJwk: agentCert.publicKeyJwk }],
    });
    expect(wrapped.agentSignatures).toEqual(bare.agentSignatures);
    expect(wrapped.agentSignatures.verified).toBeGreaterThan(0);
    expect(() => verifyAuditExport(loadExport('export-cert-lifecycle.json'), { agentKeys: [{ publicKeyJwk: { kty: 'RSA' } } as never] }))
      .toThrow(/agentKeys\[0\] is not an agent cert key JWK/);
  });

  it('with the cert key, every sealed agent signature on a cert-signed lifecycle verifies', () => {
    const result = verifyAuditExport(loadExport('export-cert-lifecycle.json'), {
      agentKeys: [agentCert.publicKeyJwk],
    });
    expect(result.valid).toBe(true);
    expect(result.optionalChecks.agent_signature).toBe('applied');
    // Every entry written by a signed request carries it: the create and its
    // two autoActivate hops, the completion, and the verdict's outcome and
    // settlement. The three gate entries are written by the worker.
    expect(result.agentSignatures.present).toBe(6);
    expect(result.agentSignatures.verified).toBe(result.agentSignatures.present);
  });

  it('a bound delegated create carries the caller cert agent signature, and it verifies', () => {
    const result = verifyAuditExport(loadExport('export-delegated-bound.json'), {
      agentKeys: [agentCert.publicKeyJwk],
    });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures).toEqual({ present: 1, verified: 1 });
  });

  it('an unbound delegated create on an API key carries no agent signature', () => {
    const result = verifyAuditExport(loadExport('export-delegated-unbound.json'), {
      agentKeys: [agentCert.publicKeyJwk],
    });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures).toEqual({ present: 0, verified: 0 });
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });

  it('a delegation root opened on the cert carries its signature, and it verifies', () => {
    const doc = loadExport('export-delegation-parent.json');
    expect(doc.entries[0]!.entryType).toBe('RECORD_CREATED');
    const result = verifyAuditExport(doc, { agentKeys: [agentCert.publicKeyJwk] });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures).toEqual({ present: 1, verified: 1 });
  });

  it('a child delegated by a second cert agent verifies, and the first agent key does not vouch for it', () => {
    const parent = loadExport('export-delegation-parent.json');
    const doc = loadExport('export-delegation-child.json');
    const created = doc.entries[0]!;
    expect(created.entryType).toBe('RECORD_DELEGATED');
    expect((created.payload as Record<string, unknown>)['parentRecordId']).toBe(parent.recordId);
    expect(created.actorOwnerId).not.toBe(parent.entries[0]!.actorOwnerId);

    const result = verifyAuditExport(doc, { agentKeys: [agentCert.publicKeyJwk] });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures).toEqual({ present: 1, verified: 0 });
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });

  it('a key for a different cert matches nothing and is never checked against the entry', () => {
    const other = generateKeyPairSync('ed25519');
    const result = verifyAuditExport(loadExport('export-cert-lifecycle.json'), {
      agentKeys: [jwkOf(other.publicKey)],
    });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures.verified).toBe(0);
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });

  it('refuses anything that is not an agent cert key JWK at the boundary', () => {
    const doc = loadExport('export-cert-lifecycle.json');
    const bad = [
      { kty: 'RSA', n: 'x', e: 'AQAB' },
      { kty: 'OKP', crv: 'X25519', x: (agentCert.publicKeyJwk as { x: string }).x },
      { kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' },
      { kty: 'AKP', alg: 'ML-DSA-44', pub: 'AA' },
      { kty: 'AKP', alg: 'ML-DSA-87', pub: 'AA' },
      { kty: 'OKP', crv: 'Ed25519', x: 'dG9vLXNob3J0' },
      null,
    ];
    for (const jwk of bad) {
      expect(() =>
        verifyAuditExport(doc, { agentKeys: [jwk as unknown as AgentPublicKeyJwk] }),
      ).toThrow(TypeError);
    }
    expect(() => buildAgentKeyRegistry('nope' as unknown as AgentPublicKeyJwk[])).toThrow(TypeError);
  });
});

// --- Synthetic envelopes: a sealed agent signature that does not verify ---

const COSE_TAG_PREFIX = 0xd2;
const KEY_ID = 'aabbccddeeff0011';
const vault = generateKeyPairSync('ed25519');
const agent = generateKeyPairSync('ed25519');
const impostor = generateKeyPairSync('ed25519');
const agentJwk = jwkOf(agent.publicKey);
const agentThumbprint = ed25519JwkThumbprint(agentJwk)!;

function agentSign(key: KeyObject, contentHex: string): string {
  return cryptoSign(null, Buffer.from(`${AGENT_SIGNATURE_CONTEXT}${contentHex}`, 'utf8'), key).toString('base64');
}

function envelopeWith(onBehalfOf: Record<string, unknown>): NormalizedEntry {
  const protectedMap = new Map<number, unknown>([
    [1, -8],
    [4, Buffer.from(KEY_ID, 'hex')],
    [-65537, new Map<number, unknown>([[1, 1], [2, null]])],
  ]);
  const protectedBstr = cborEncode(protectedMap, rfc8949EncodeOptions);
  const payloadBstr = cborEncode(
    { predicate: { record_id: 'r', entry_type: 'RECORD_CREATED', on_behalf_of: onBehalfOf } },
    rfc8949EncodeOptions,
  );
  const toBeSigned = cborEncode(['Signature1', protectedBstr, new Uint8Array(0), payloadBstr], rfc8949EncodeOptions);
  const signature = cryptoSign(null, toBeSigned, vault.privateKey);
  const body = cborEncode([protectedBstr, new Map(), payloadBstr, signature], rfc8949EncodeOptions);
  const envelope = new Uint8Array(1 + body.length);
  envelope[0] = COSE_TAG_PREFIX;
  envelope.set(body, 1);
  return {
    scopeId: 'agent-sig-test',
    chainPosition: 1,
    payloadHash: sha256Hex(envelope),
    previousHash: null,
    coseSign1: Buffer.from(envelope).toString('base64'),
    signingKeyId: KEY_ID,
  };
}

const vaultKeys = buildKeyRegistry([
  {
    keyId: KEY_ID,
    spkiBase64: (vault.publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64'),
    source: 'supplied',
  },
]);
const agentKeys = buildAgentKeyRegistry([agentJwk]);
const contentHex = createHash('sha256').update('{"type":"t","criteria":{}}').digest('hex');

function sealed(overrides: { validated?: boolean; signature?: Record<string, unknown> } = {}) {
  return envelopeWith({
    validated: overrides.validated ?? true,
    cert: { id: '00000000-0000-4000-8000-000000000001', thumbprint: agentThumbprint, expires_at: 1 },
    agent_signature: overrides.signature ?? {
      alg: 'EdDSA',
      content_hash: `sha256:${contentHex}`,
      signature: agentSign(agent.privateKey, contentHex),
    },
  });
}

describe('agent signature re-check on synthetic entries', () => {
  it('verifies a good sealed signature', () => {
    const result = verifyChain([sealed()], vaultKeys, { agentKeys });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures).toEqual({ present: 1, verified: 1 });
    expect(result.optionalChecks.agent_signature).toBe('applied');
  });

  it('fails a sealed signature made by a key other than the one the cert names', () => {
    const entry = sealed({
      signature: { alg: 'EdDSA', content_hash: `sha256:${contentHex}`, signature: agentSign(impostor.privateKey, contentHex) },
    });
    const result = verifyChain([entry], vaultKeys, { agentKeys });
    expect(result.valid).toBe(false);
    expect(result.brokenAt?.code).toBe('CHAIN_AGENT_SIGNATURE_INVALID');
    // The envelope itself verified: the finding is about the sealed claim.
    expect(result.entries[0]!.signature).toBe('ok');
    expect(result.agentSignatures).toEqual({ present: 1, verified: 0 });
  });

  it('fails a signature over a different content hash', () => {
    const otherHex = createHash('sha256').update('something else').digest('hex');
    const entry = sealed({
      signature: { alg: 'EdDSA', content_hash: `sha256:${contentHex}`, signature: agentSign(agent.privateKey, otherHex) },
    });
    expect(verifyChain([entry], vaultKeys, { agentKeys }).brokenAt?.code).toBe('CHAIN_AGENT_SIGNATURE_INVALID');
  });

  it('fails shapes nothing can verify', () => {
    const good = agentSign(agent.privateKey, contentHex);
    // A base64url signature is only distinguishable from unpadded standard
    // base64 when it carries `-` or `_`, so sign content whose signature has
    // `+` or `/`. Ed25519 is deterministic, so the search is too.
    let urlHex = contentHex;
    for (let i = 0; !/[+/]/.test(agentSign(agent.privateKey, urlHex)); i++) {
      urlHex = createHash('sha256').update(`url-shape-${i}`).digest('hex');
    }
    const urlSig = Buffer.from(agentSign(agent.privateKey, urlHex), 'base64').toString('base64url');
    const shapes = [
      { alg: 'ES256', content_hash: `sha256:${contentHex}`, signature: good },
      { alg: 'EdDSA', content_hash: contentHex, signature: good },
      { alg: 'EdDSA', content_hash: `sha256:${urlHex}`, signature: urlSig },
      { alg: 'EdDSA', content_hash: `sha256:${contentHex}`, signature: 42 },
    ];
    for (const signature of shapes) {
      const result = verifyChain([sealed({ signature })], vaultKeys, { agentKeys });
      expect(result.brokenAt?.code, JSON.stringify(signature)).toBe('CHAIN_AGENT_SIGNATURE_INVALID');
    }
  });

  it('leaves a caller-asserted identity unchecked, whatever its sealed signature says', () => {
    const entry = sealed({
      validated: false,
      signature: { alg: 'EdDSA', content_hash: `sha256:${contentHex}`, signature: agentSign(impostor.privateKey, contentHex) },
    });
    const result = verifyChain([entry], vaultKeys, { agentKeys });
    expect(result.valid).toBe(true);
    expect(result.agentSignatures).toEqual({ present: 1, verified: 0 });
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });

  it('never runs without agentKeys', () => {
    const entry = sealed({
      signature: { alg: 'EdDSA', content_hash: `sha256:${contentHex}`, signature: agentSign(impostor.privateKey, contentHex) },
    });
    const result = verifyChain([entry], vaultKeys);
    expect(result.valid).toBe(true);
    expect(result.optionalChecks.agent_signature).toBe('skipped_no_input');
  });
});

// --- Cert keys from Server 4.0.0: ML-DSA-87, ML-DSA-65 and ES384 ---

type NewAlg = 'ML-DSA-87' | 'ML-DSA-65' | 'ES384';

function newAgent(alg: NewAlg) {
  const pair = alg === 'ES384' ? generateKeyPairSync('ec', { namedCurve: 'secp384r1' }) : generateKeyPairSync(alg === 'ML-DSA-87' ? 'ml-dsa-87' : 'ml-dsa-65');
  // Node's own JWK export, with only the members a cert key carries.
  const exported = pair.publicKey.export({ format: 'jwk' }) as Record<string, string>;
  const jwk = (alg === 'ES384'
    ? { kty: 'EC', crv: 'P-384', x: exported['x']!, y: exported['y']! }
    : { kty: 'AKP', alg, pub: exported['pub']! }) as AgentPublicKeyJwk;
  // RFC 7638 / RFC 9964, written out: required members in lexicographic order.
  const members = alg === 'ES384'
    ? `{"crv":"P-384","kty":"EC","x":"${exported['x']}","y":"${exported['y']}"}`
    : `{"alg":"${alg}","kty":"AKP","pub":"${exported['pub']}"}`;
  const sign = (hex: string): string => {
    const input = Buffer.from(`${AGENT_SIGNATURE_CONTEXT}${hex}`, 'utf8');
    return (alg === 'ES384'
      ? cryptoSign('sha384', input, { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })
      : cryptoSign(null, input, pair.privateKey)).toString('base64');
  };
  return {
    alg,
    jwk,
    thumbprint: `sha256:${createHash('sha256').update(members).digest('hex')}`,
    spki: (pair.publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64'),
    sign,
  };
}

function sealedBy(a: ReturnType<typeof newAgent>, signature: Record<string, unknown>) {
  return envelopeWith({
    validated: true,
    cert: { id: '00000000-0000-4000-8000-000000000002', thumbprint: a.thumbprint, expires_at: 1 },
    agent_signature: signature,
  });
}

describe.each(['ML-DSA-87', 'ML-DSA-65', 'ES384'] as const)('agent signature under a %s cert key', (alg) => {
  const a = newAgent(alg);
  const keys = buildAgentKeyRegistry([a.jwk]);
  const good = { alg, content_hash: `sha256:${contentHex}`, signature: a.sign(contentHex) };

  it('reads the JWK into the thumbprint the Server seals and the SPKI the key is', () => {
    expect(agentJwkThumbprint(a.jwk)).toBe(a.thumbprint);
    expect(agentJwkToSpki(a.jwk)).toBe(a.spki);
    // Members the Server tolerates and does not store are not hashed.
    expect(agentJwkThumbprint({ ...a.jwk, use: 'sig', kid: 'k1' })).toBe(a.thumbprint);
  });

  it('verifies a good sealed signature', () => {
    const result = verifyChain([sealedBy(a, good)], vaultKeys, { agentKeys: keys });
    expect(result.brokenAt).toBeUndefined();
    expect(result.agentSignatures).toEqual({ present: 1, verified: 1 });
  });

  it('fails a signature over another content hash, and one by another key', () => {
    const otherHex = createHash('sha256').update('something else').digest('hex');
    expect(verifyChain([sealedBy(a, { ...good, signature: a.sign(otherHex) })], vaultKeys, { agentKeys: keys }).brokenAt?.code).toBe('CHAIN_AGENT_SIGNATURE_INVALID');
    expect(verifyChain([sealedBy(a, { ...good, signature: newAgent(alg).sign(contentHex) })], vaultKeys, { agentKeys: keys }).brokenAt?.code).toBe('CHAIN_AGENT_SIGNATURE_INVALID');
  });

  it('a sealed alg that names another algorithm than the key is invalid, and the finding says which', () => {
    expect(verifyAgentSignature(a.spki, { alg: 'EdDSA', contentHash: good.content_hash, signature: good.signature })).toBe('invalid');
    const result = verifyChain([sealedBy(a, { ...good, alg: alg === 'ES384' ? 'ML-DSA-87' : 'ES384' })], vaultKeys, { agentKeys: keys });
    expect(result.brokenAt).toMatchObject({ code: 'CHAIN_AGENT_SIGNATURE_INVALID', detail: expect.stringMatching(new RegExp(`that key is ${alg}`)) as unknown });
  });

  it('a signature that is not standard base64 at the algorithm length is malformed', () => {
    const bytes = Buffer.from(good.signature, 'base64');
    expect(verifyAgentSignature(a.spki, { alg, contentHash: good.content_hash, signature: bytes.subarray(1).toString('base64') })).toBe('malformed');
    expect(verifyAgentSignature(a.spki, { alg, contentHash: good.content_hash, signature: `${good.signature} ` })).toBe('malformed');
    expect(verifyAgentSignature(a.spki, { alg, contentHash: good.content_hash, signature: bytes.toString('hex') })).toBe('malformed');
  });
});

describe('agent signature labels', () => {
  it('an Ed25519 cert key still verifies as EdDSA, and is invalid under a new label', () => {
    const spki = (agent.publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
    const signature = agentSign(agent.privateKey, contentHex);
    expect(verifyAgentSignature(spki, { alg: 'EdDSA', contentHash: `sha256:${contentHex}`, signature })).toBe('ok');
    expect(verifyAgentSignature(spki, { alg: 'ML-DSA-87', contentHash: `sha256:${contentHex}`, signature })).toBe('invalid');
    expect(verifyAgentSignature(spki, { alg: 'ES256', contentHash: `sha256:${contentHex}`, signature })).toBe('malformed');
  });

  it('an ES384 signature verifies in either S half', () => {
    const a = newAgent('ES384');
    const order = BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');
    const sig = Buffer.from(a.sign(contentHex), 'base64');
    const flipped = Buffer.from(sig);
    Buffer.from((order - BigInt(`0x${sig.subarray(48).toString('hex')}`)).toString(16).padStart(96, '0'), 'hex').copy(flipped, 48);
    for (const s of [sig, flipped]) {
      expect(verifyAgentSignature(a.spki, { alg: 'ES384', contentHash: `sha256:${contentHex}`, signature: s.toString('base64') })).toBe('ok');
    }
  });
});
