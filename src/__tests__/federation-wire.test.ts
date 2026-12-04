/**
 * The sealed federation message on a receiving Server's chain entry
 * (`payload.wire`): its body hash and its agreement with the entry on every
 * sealed message, and its signature under the sender's federation key when
 * one is supplied. A wire is sealed here the way the Server seals it, from a
 * test sender key the walk under test never saw.
 */
import { createHash, generateKeyPairSync, sign, sign as edSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import {
  FederationKeyHistoryError,
  buildFederationKeyRegistry,
  canonicalizeJson,
  type FederationKeyHistoryDocument,
  federationSignInput,
  normalizeFederationKey,
  verifyFederationAck,
  verifyFederationCoSign,
  type FederationWire,
} from '../federation-wire.js';
import { buildPredicateForRow } from '../primitives.js';
import { load } from './export-fixtures.js';
import { makeKey, type TestKey } from './key-statements-helpers.js';

const SENDER_HUB = 'hub-sender';
const RECIPIENT_HUB = 'hub-receiver';

/** A message sealed the way the Server's peer-auth hook seals it. */
function sealed(sender: TestKey, body: Record<string, unknown>, over: Partial<FederationWire> = {}): FederationWire {
  const bodyHash = createHash('sha256').update(canonicalizeJson(body), 'utf8').digest('hex');
  const wire: FederationWire = {
    scheme: 'agledger.federation.v2',
    senderHubId: SENDER_HUB,
    senderPublicKey: sender.publicKey,
    recipientHubId: RECIPIENT_HUB,
    method: 'POST',
    path: '/federation/v1/state-transition',
    bodyHash,
    timestamp: '2026-10-22T18:00:00.000Z',
    nonce: 'a1b2c3d4e5f60718a1b2c3d4e5f60718',
    signature: '',
    body,
    ...over,
  };
  const priv = { key: Buffer.from(sender.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
  wire.signature = sign(null, Buffer.from(federationSignInput(wire), 'utf8'), priv).toString('hex');
  return { ...wire, ...over };
}

/**
 * valid.json with entry `at` rewritten as a FEDERATION_STATE_SYNC that seals
 * `wire` (its predicate rebuilt from the new row, extension fields kept), then
 * every entry re-signed under `vault` and the chain relinked. What a
 * receiving Server's export looks like, under a key this test holds.
 */
function exportWithWire(vault: TestKey, at: number, payload: Record<string, unknown>, createdAt?: string): RecordAuditExportInput {
  const exp = load('valid.json');
  if (createdAt !== undefined) exp.entries[at]!.createdAt = createdAt;
  const priv = { key: Buffer.from(vault.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
  let prev: Buffer | null = null;
  exp.entries.forEach((e, i) => {
    const [prot0, , payload0] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
    let payloadBstr = payload0;
    if (i === at) {
      const stmt = cborDecode(payload0, { useMaps: false }) as Record<string, unknown>;
      const signed = stmt['predicate'] as Record<string, unknown>;
      const rebuilt = buildPredicateForRow(e.recordId ?? null, 'FEDERATION_STATE_SYNC', payload)!;
      for (const k of ['on_behalf_of', 'traceparent']) if (k in signed) rebuilt[k] = signed[k];
      stmt['predicate'] = rebuilt;
      payloadBstr = cborEncode(stmt, rfc8949EncodeOptions);
      e.entryType = 'FEDERATION_STATE_SYNC';
      e.payload = payload;
    }
    const header = cborDecode(prot0, { useMaps: true }) as Map<number, unknown>;
    header.set(4, Uint8Array.from(Buffer.from(vault.kid, 'hex')));
    (header.get(-65537) as Map<number, unknown>).set(2, prev === null ? null : Uint8Array.from(prev));
    const prot = cborEncode(header, rfc8949EncodeOptions);
    const sig = sign(null, cborEncode(['Signature1', prot, new Uint8Array(0), payloadBstr], rfc8949EncodeOptions), priv);
    const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, new Map(), payloadBstr, Uint8Array.from(sig)], rfc8949EncodeOptions))]);
    const hash = createHash('sha256').update(envelope).digest();
    e.integrity.coseSign1 = envelope.toString('base64');
    e.integrity.payloadHash = hash.toString('hex');
    e.integrity.previousHash = prev === null ? null : prev.toString('hex');
    e.integrity.signingKeyId = vault.kid;
    prev = hash;
  });
  const m = exp.exportMetadata;
  m.signingPublicKeys = { [vault.kid]: vault.publicKey };
  m.signingKeyWindows = { [vault.kid]: { activatedAt: '2026-09-01T00:00:00.000Z', retiredAt: null } };
  delete m.signingKeyStatements;
  delete m.anchoredFrom;
  return exp;
}

const vault = makeKey();
const sender = makeKey();
const stranger = makeKey();
const AT = 1;
const recordId = load('valid.json').entries[AT]!.recordId!;
const body = {
  recordId,
  state: 'FULFILLED',
  type: 'principal-gate-generic-v1',
  idempotencyKey: '0199a8f0-0000-7000-8000-00000000c0de',
  schemaRef: { type: 'principal-gate-generic-v1', manifestDigest: 'sha256:' + 'ab'.repeat(32) },
  principalAgentId: '0199a8f0-0000-7000-8000-000000000001',
  performerAgentId: '0199a8f0-0000-7000-8000-000000000002',
};
const projection = (wire: FederationWire, over: Record<string, unknown> = {}) => ({
  peerHubId: SENDER_HUB,
  recordType: 'principal-gate-generic-v1',
  state: 'FULFILLED',
  principalAgentId: body.principalAgentId,
  performerAgentId: body.performerAgentId,
  schemaRef: body.schemaRef,
  outcome: 'inserted',
  wire,
  ...over,
});
/** The raw 32 bytes of an SPKI DER Ed25519 key, base64: the other form the peer table holds. */
const raw32 = (spki: string) => Buffer.from(spki, 'base64').subarray(12).toString('base64');

describe('a sealed federation message on a receiver\'s chain', () => {
  it('is held to its body hash and its entry without any key, and counted as present, not verified', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body)));
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.federation_wire).toBe('applied');
    expect(r.federationWire).toEqual({ present: 1, verified: 0, failed: 0, afterRetirement: 0 });
  });

  it('is verified under the sender\'s federation key, given as SPKI DER or as the raw 32 bytes', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body)));
    for (const key of [sender.publicKey, raw32(sender.publicKey)]) {
      const r = verifyAuditExport(exp, { federationKeys: { [SENDER_HUB]: key } });
      expect(r.valid).toBe(true);
      expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
    }
    const listed = verifyAuditExport(exp, { federationKeys: [{ hubId: SENDER_HUB, publicKey: sender.publicKey }] });
    expect(listed.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
  });

  it('a key for another hub checks nothing here', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body)));
    const r = verifyAuditExport(exp, { federationKeys: { 'hub-other': stranger.publicKey } });
    expect(r.valid).toBe(true);
    expect(r.federationWire).toEqual({ present: 1, verified: 0, failed: 0, afterRetirement: 0 });
  });

  it('fails when the sealed sender key is not the key the sender\'s operator supplied', () => {
    // The receiver accepted the message under some key; the auditor holds the
    // sender's real one. A receiver that registered a key of its own choosing
    // could seal messages it wrote itself.
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body)));
    const r = verifyAuditExport(exp, { federationKeys: { [SENDER_HUB]: stranger.publicKey } });
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toMatchObject({ position: AT + 1, code: 'CHAIN_FEDERATION_WIRE_INVALID' });
    expect(r.brokenAt?.detail).toContain('not the federation key supplied');
    expect(r.federationWire).toEqual({ present: 1, verified: 0, failed: 1, afterRetirement: 0 });
  });

  it('fails when the signature does not verify under the supplied key', () => {
    // Sealed under the sender's key id but signed by someone else: the
    // receiver is asserting a message the sender never signed.
    const forged = sealed(stranger, body, { senderPublicKey: sender.publicKey });
    const exp = exportWithWire(vault, AT, projection(forged));
    expect(verifyAuditExport(exp).valid).toBe(true);
    const r = verifyAuditExport(exp, { federationKeys: { [SENDER_HUB]: sender.publicKey } });
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toMatchObject({ position: AT + 1, code: 'CHAIN_FEDERATION_WIRE_INVALID' });
    expect(r.brokenAt?.detail).toContain('does not verify');
    expect(r.federationWire).toEqual({ present: 1, verified: 0, failed: 1, afterRetirement: 0 });
  });

  it('fails when the sealed body no longer hashes to what was signed, with or without a key', () => {
    const wire = sealed(sender, body);
    const edited = { ...wire, body: { ...body, state: 'CANCELLED' } };
    const exp = exportWithWire(vault, AT, projection(edited, { state: 'CANCELLED' }));
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toMatchObject({ position: AT + 1, code: 'CHAIN_FEDERATION_WIRE_INVALID' });
    expect(r.brokenAt?.detail).toContain('does not hash');
    expect(r.federationWire).toEqual({ present: 1, verified: 0, failed: 1, afterRetirement: 0 });
  });

  it('fails when the entry asserts a state the sealed body does not carry', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body), { state: 'CANCELLED' }));
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.code).toBe('CHAIN_FEDERATION_WIRE_INVALID');
    expect(r.brokenAt?.detail).toContain('Entry state is "CANCELLED"');
  });

  it('fails a state sync whose sealed body names no record, and one whose body names a non-string', () => {
    for (const recordIdValue of [undefined, null, 7]) {
      const { recordId: _omit, ...rest } = body;
      const bare = recordIdValue === undefined ? rest : { ...rest, recordId: recordIdValue };
      const exp = exportWithWire(vault, AT, projection(sealed(sender, bare)));
      const r = verifyAuditExport(exp);
      expect(r.valid, String(recordIdValue)).toBe(false);
      expect(r.brokenAt).toMatchObject({ position: AT + 1, code: 'CHAIN_FEDERATION_WIRE_INVALID' });
      expect(r.brokenAt?.detail).toContain('must name its record');
    }
  });

  it('verifies a dispute projection, which is a state sync with no state, and fails one that drops its dispute id', () => {
    const disputeBody = {
      recordId,
      action: 'opened',
      disputeId: '0199a8f0-0000-7000-8000-00000000d15b',
      disputeStatus: 'OPEN',
      idempotencyKey: '0199a8f0-0000-7000-8000-00000000c0df',
      schemaRef: body.schemaRef,
    };
    const disputeEntry = (wire: FederationWire, over: Record<string, unknown> = {}) => ({
      peerHubId: SENDER_HUB,
      kind: 'dispute',
      action: disputeBody.action,
      disputeId: disputeBody.disputeId,
      disputeStatus: disputeBody.disputeStatus,
      wire,
      ...over,
    });
    const ok = verifyAuditExport(exportWithWire(vault, AT, disputeEntry(sealed(sender, disputeBody))));
    expect(ok.valid).toBe(true);
    const { disputeId: _d, ...noDispute } = disputeBody;
    const bad = verifyAuditExport(exportWithWire(vault, AT, disputeEntry(sealed(sender, noDispute), { disputeId: null })));
    expect(bad.valid).toBe(false);
    expect(bad.brokenAt?.detail).toContain('must carry disputeId');
  });

  it('fails when only one side of a compared field is present', () => {
    const { state: _s, ...noState } = body;
    const missingInBody = verifyAuditExport(exportWithWire(vault, AT, projection(sealed(sender, noState))));
    expect(missingInBody.valid).toBe(false);
    expect(missingInBody.brokenAt?.detail).toContain('the entry asserts what the sender did not sign');
    const missingInEntry = verifyAuditExport(exportWithWire(vault, AT, projection(sealed(sender, body), { recordType: null })));
    expect(missingInEntry.valid).toBe(false);
    expect(missingInEntry.brokenAt?.detail).toContain('leaves out what the sender signed');
    const optionalOnBoth = verifyAuditExport(exportWithWire(vault, AT, projection(sealed(sender, body))));
    expect(optionalOnBoth.valid).toBe(true);
  });

  it('fails an entry with no payload or entryType once federation keys are supplied, and marks the check not_checked', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body)));
    for (const field of ['payload', 'entryType'] as const) {
      const cut = structuredClone(exp);
      if (field === 'payload') delete cut.entries[AT + 1]!.payload;
      else delete cut.entries[AT + 1]!.entryType;
      const plain = verifyAuditExport(cut);
      expect(plain.valid, field).toBe(false);
      expect(plain.brokenAt).toMatchObject({ position: AT + 2, code: 'CHAIN_PAYLOAD_BINDING_MISMATCH' });
      expect(plain.optionalChecks.payload_binding).toBe('not_checked');
      const keyed = verifyAuditExport(cut, { federationKeys: { [SENDER_HUB]: sender.publicKey } });
      expect(keyed.valid).toBe(false);
      expect(keyed.optionalChecks.federation_wire).toBe('not_checked');
    }
  });

  it('fails when the entry names a peer other than the sealed sender', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body), { peerHubId: 'hub-other' }));
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.detail).toContain('names peer hub-other');
  });

  describe('on a projection held under a fresh local id', () => {
    // The sender named `wireId`; the receiver already held it, so the
    // projection lives under the export's own record id and its entries sign
    // `origin`. The sealed body keeps the id the sender named.
    const wireId = '0199a8f0-0000-7000-8000-0000000000aa';
    const wireBody = { ...body, recordId: wireId };

    it('verifies when origin names the sender and the record id it sealed', () => {
      const exp = exportWithWire(vault, AT, projection(sealed(sender, wireBody), { origin: { peerHubId: SENDER_HUB, recordId: wireId } }));
      const r = verifyAuditExport(exp, { federationKeys: { [SENDER_HUB]: sender.publicKey } });
      expect(r.brokenAt).toBeUndefined();
      expect(r.valid).toBe(true);
      expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
    });

    it('verifies when origin names the entry\'s own record, as on a projection that kept the sent id', () => {
      const exp = exportWithWire(vault, AT, projection(sealed(sender, body), { origin: { peerHubId: SENDER_HUB, recordId } }));
      expect(verifyAuditExport(exp).valid).toBe(true);
    });

    it('fails when origin names a record id other than the one sealed', () => {
      const exp = exportWithWire(vault, AT, projection(sealed(sender, wireBody), { origin: { peerHubId: SENDER_HUB, recordId } }));
      const r = verifyAuditExport(exp);
      expect(r.valid).toBe(false);
      expect(r.brokenAt).toMatchObject({ position: AT + 1, code: 'CHAIN_FEDERATION_WIRE_INVALID' });
      expect(r.brokenAt?.detail).toContain(`Entry origin names record ${recordId}, the sealed message names record ${wireId}`);
    });

    it('fails when origin names a sender other than the one that sealed the message', () => {
      const exp = exportWithWire(vault, AT, projection(sealed(sender, wireBody), { origin: { peerHubId: 'hub-other', recordId: wireId } }));
      const r = verifyAuditExport(exp);
      expect(r.valid).toBe(false);
      expect(r.brokenAt?.detail).toContain('Entry origin names peer hub-other');
    });

    it('fails without origin, since the sealed message then names another record', () => {
      const exp = exportWithWire(vault, AT, projection(sealed(sender, wireBody)));
      const r = verifyAuditExport(exp);
      expect(r.valid).toBe(false);
      expect(r.brokenAt?.detail).toContain(`Entry is on record ${recordId}, the sealed message names record ${wireId}`);
    });

    it('fails an origin that is not an object naming both fields', () => {
      for (const origin of ['hub-sender', [SENDER_HUB, wireId], { peerHubId: SENDER_HUB }]) {
        const exp = exportWithWire(vault, AT, projection(sealed(sender, wireBody), { origin }));
        const r = verifyAuditExport(exp);
        expect(r.valid).toBe(false);
        expect(r.brokenAt?.code).toBe('CHAIN_FEDERATION_WIRE_INVALID');
      }
    });
  });

  it('fails a wire that is not a sealed message at all', () => {
    const exp = exportWithWire(vault, AT, projection(sealed(sender, body), { wire: 'yes' }));
    const r = verifyAuditExport(exp);
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.code).toBe('CHAIN_FEDERATION_WIRE_INVALID');
  });

  it('an export with no sealed message reports the check as not applicable', () => {
    const r = verifyAuditExport(load('valid.json'));
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.federation_wire).toBe('skipped_no_input');
    expect(r.federationWire).toEqual({ present: 0, verified: 0, failed: 0, afterRetirement: 0 });
  });

  it('refuses a key that is not a federation key before verifying anything', () => {
    expect(() => buildFederationKeyRegistry({ [SENDER_HUB]: 'not a key' })).toThrow(TypeError);
    expect(() => buildFederationKeyRegistry({ [SENDER_HUB]: makeKey('ES256').publicKey })).toThrow(/not a federation public key/);
    expect(() => buildFederationKeyRegistry([{ hubId: '', publicKey: sender.publicKey }])).toThrow(/names no hubId/);
    expect(() => verifyAuditExport(load('valid.json'), { federationKeys: { [SENDER_HUB]: 'nope' } })).toThrow(TypeError);
  });
});

describe('normalizeFederationKey', () => {
  it('maps the raw 32 bytes onto the SPKI DER form and keeps SPKI DER as it is', () => {
    expect(normalizeFederationKey(raw32(sender.publicKey))).toBe(sender.publicKey);
    expect(normalizeFederationKey(sender.publicKey)).toBe(sender.publicKey);
    expect(normalizeFederationKey(makeKey('ES256').publicKey)).toBeNull();
    expect(normalizeFederationKey('')).toBeNull();
  });
});

describe('canonicalizeJson', () => {
  it('produces the RFC 8785 test vector', () => {
    // RFC 8785 section 3.3's sample, as JSON.parse reads it.
    const input = JSON.parse('{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\u002f","literals":[null,true,false]}');
    expect(canonicalizeJson(input)).toBe(
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
    );
  });

  it('drops undefined members, writes -0 as 0 and sorts keys by code unit', () => {
    expect(canonicalizeJson({ b: 1, a: undefined, c: -0, 'Z': [undefined, NaN] })).toBe('{"Z":[null,null],"b":1,"c":0}');
  });
});


/**
 * Key histories served by a real Server (`GET /.well-known/agledger-federation-keys.json`)
 * booted on K1, then K2 with K1 as AGLEDGER_FEDERATION_SIGNING_KEY_PREVIOUS,
 * then K3 with K2 (`succession.json`), then K4 naming K3 only by
 * AGLEDGER_FEDERATION_SIGNING_KEY_PREVIOUS_SPKI_SHA256 (`genesis-by-digest.json`).
 * `keys.json` holds the four test keys, so a message can be sealed under each.
 *
 * Windows in succession.json: K1 from the start to 04:22:03.323630Z, K2 to
 * 04:22:09.386169Z, K3 after.
 */
describe('a sealed federation message under a key the sender has since changed', () => {
  const dir = new URL('./fixtures/federation-key-history/', import.meta.url);
  const read = <T>(name: string): T => JSON.parse(readFileSync(new URL(name, dir), 'utf8')) as T;
  const fedKeys = read<Record<string, { privateKey: string; publicKey: string }> & { instanceId: string }>('keys.json');
  const hub = fedKeys.instanceId;
  const k = (name: 'K1' | 'K2' | 'K3' | 'K4'): TestKey => ({ ...(fedKeys[name] as { privateKey: string; publicKey: string }), kid: '' }) as TestKey;
  const succession = read<FederationKeyHistoryDocument>('succession.json');
  const byDigest = read<FederationKeyHistoryDocument>('genesis-by-digest.json');

  /**
   * An export whose entry seals a message the sender signed under `key` at
   * `signedAt`. The entry's `createdAt` is set to a time inside no window at
   * all, so a test passes only if the walk places the message by the signed
   * timestamp.
   */
  const exportUnder = (key: TestKey, signedAt: string, createdAt = '2030-01-01T00:00:00.000Z') => {
    const wire = sealed(key, body, { senderHubId: hub, timestamp: signedAt });
    // `sealed` signs before the override lands; re-sign over the real sender hub and timestamp.
    const priv = { key: Buffer.from(key.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
    wire.signature = sign(null, Buffer.from(federationSignInput(wire), 'utf8'), priv).toString('hex');
    return exportWithWire(vault, AT, projection(wire, { peerHubId: hub }), createdAt);
  };

  it('verifies an entry sealed under an earlier key, linked to the key you pinned by successions', () => {
    const r = verifyAuditExport(exportUnder(k('K1'), '2026-11-05T04:22:02.000Z'), {
      federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
    });
    expect(r.valid).toBe(true);
    expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
  });

  it('walks forward too: a pin on the oldest key trusts the keys it handed over to', () => {
    const r = verifyAuditExport(exportUnder(k('K3'), '2026-11-05T04:22:10.000Z'), {
      federationKeys: [{ hubId: hub, publicKey: k('K1').publicKey, history: succession }],
    });
    expect(r.valid).toBe(true);
    expect(r.federationWire.verified).toBe(1);
  });

  it('without the history, the earlier key is not the key you pinned, and the failure says what to supply', () => {
    const r = verifyAuditExport(exportUnder(k('K1'), '2026-11-05T04:22:02.000Z'), { federationKeys: { [hub]: k('K3').publicKey } });
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.code).toBe('CHAIN_FEDERATION_WIRE_INVALID');
    expect(r.brokenAt?.detail).toMatch(/agledger-federation-keys\.json/);
  });

  // K2 is activated, and K1 retired, at 04:22:03.323630Z. The signing
  // process's clock and the sender's database clock may differ, so each edge
  // carries FEDERATION_KEY_WINDOW_SKEW_MS (300 s).
  it('fails a message signed under a key more than the allowance before the key was activated', () => {
    const r = verifyAuditExport(exportUnder(k('K2'), '2026-11-05T04:17:03.322Z'), {
      federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
    });
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.detail).toMatch(/activates at 2026-11-05T04:22:03\.323630Z/);
  });

  it('verifies a message signed under a key within the allowance before its activation', () => {
    for (const signedAt of ['2026-11-05T04:22:01.000Z', '2026-11-05T04:17:03.323Z']) {
      const r = verifyAuditExport(exportUnder(k('K2'), signedAt), {
        federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
      });
      expect(r.valid).toBe(true);
      expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
    }
  });

  it('fails a message signed under a key more than the allowance after the key was retired', () => {
    const r = verifyAuditExport(exportUnder(k('K1'), '2026-11-05T04:27:03.324Z'), {
      federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
    });
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.code).toBe('CHAIN_FEDERATION_WIRE_INVALID');
    expect(r.brokenAt?.detail).toMatch(/retired at 2026-11-05T04:22:03\.323630Z/);
    expect(r.federationWire.afterRetirement).toBe(0);
  });

  it('verifies but counts that message when allowAfterRetirement is given', () => {
    const r = verifyAuditExport(exportUnder(k('K1'), '2026-11-05T04:27:03.324Z'), {
      federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
      allowAfterRetirement: true,
    });
    expect(r.valid).toBe(true);
    expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 1 });
  });

  it('does not count a message signed within the allowance after its key was retired', () => {
    for (const signedAt of ['2026-11-05T04:22:05.000Z', '2026-11-05T04:27:03.323Z']) {
      const r = verifyAuditExport(exportUnder(k('K1'), signedAt), {
        federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
      });
      expect(r.valid).toBe(true);
      expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
    }
  });

  it('reads windows from the signed statements, never from the unsigned keys summary', () => {
    const doctored = structuredClone(succession) as FederationKeyHistoryDocument & { keys: Array<{ activatedAt: string | null }> };
    for (const key of doctored.keys) key.activatedAt = null;
    const r = verifyAuditExport(exportUnder(k('K2'), '2026-11-05T04:16:00.000Z'), {
      federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: doctored }],
    });
    expect(r.valid).toBe(false);
  });

  it('a genesis naming its predecessor by digest links nothing; pin the older key too to trust it', () => {
    const k3msg = exportUnder(k('K3'), '2026-11-05T04:22:10.000Z');
    const onlyNew = verifyAuditExport(k3msg, { federationKeys: [{ hubId: hub, publicKey: k('K4').publicKey, history: byDigest }] });
    expect(onlyNew.valid).toBe(false);
    expect(onlyNew.brokenAt?.detail).toMatch(/linked: false/);
    const both = [
      { hubId: hub, publicKey: k('K4').publicKey, history: byDigest },
      { hubId: hub, publicKey: k('K3').publicKey },
    ];
    expect(verifyAuditExport(k3msg, { federationKeys: both }).valid).toBe(true);
    // K1 sits behind K3 by successions both keys signed.
    expect(verifyAuditExport(exportUnder(k('K1'), '2026-11-05T04:22:02.000Z'), { federationKeys: both }).valid).toBe(true);
  });

  it('refuses, before verifying anything, a history that was altered, is another hub\'s, or never reaches the pin', () => {
    const altered = structuredClone(succession);
    const stmt = altered.statements[1]!;
    (altered.statements as Array<typeof stmt>)[1] = { ...stmt, payload: stmt.payload.replace('04:22:03', '04:21:03') };
    // A statement that does not verify takes no part, so what rests on it is not trusted.
    const pinned = (publicKey: string) => () => buildFederationKeyRegistry([{ hubId: hub, publicKey, history: altered }]);
    const whole = buildFederationKeyRegistry([{ hubId: hub, publicKey: k('K3').publicKey, history: succession }]).get(hub)!;
    let withAltered: ReturnType<typeof buildFederationKeyRegistry> | null = null;
    try {
      withAltered = pinned(k('K3').publicKey)();
    } catch (err) {
      expect(err).toBeInstanceOf(FederationKeyHistoryError);
      expect((err as FederationKeyHistoryError).code).toBe('FEDERATION_KEY_HISTORY_INVALID');
      expect((err as Error).message).toMatch(/do not verify and take no part/);
    }
    if (withAltered !== null) expect(withAltered.get(hub)!.length).toBeLessThan(whole.length);
    expect(() => buildFederationKeyRegistry([{ hubId: 'another-hub', publicKey: k('K3').publicKey, history: succession }])).toThrow(/key history of hub/);
    expect(() => buildFederationKeyRegistry([{ hubId: hub, publicKey: stranger.publicKey, history: succession }])).toThrow(/no key pinned for hub .* is a key the history given for it admits/);
    expect(() => buildFederationKeyRegistry([{ hubId: hub, publicKey: stranger.publicKey, history: succession }])).toThrow(FederationKeyHistoryError);
  });

  it('places a message by its signed timestamp: an edited createdAt moves no verdict', () => {
    const opts = { federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }] };
    // Inside K2's window by the signature, outside it by either createdAt.
    for (const createdAt of ['2026-11-05T04:22:01.000Z', '2026-11-05T04:22:20.000Z']) {
      const r = verifyAuditExport(exportUnder(k('K2'), '2026-11-05T04:22:05.000Z', createdAt), opts);
      expect(r.valid).toBe(true);
      expect(r.federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
    }
  });

  it('an edited wire.timestamp breaks the receiver\'s signature over the entry', () => {
    const exp = exportUnder(k('K2'), '2026-11-05T04:22:05.000Z');
    const wire = exp.entries[AT]!.payload!.wire as FederationWire;
    wire.timestamp = '2026-11-05T04:22:20.000Z';
    const r = verifyAuditExport(exp, { federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }] });
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.code).toBe('CHAIN_PAYLOAD_BINDING_MISMATCH');
  });

  it('fails a message whose timestamp is not an RFC 3339 instant when its key has a window', () => {
    const r = verifyAuditExport(exportUnder(k('K2'), 'Thu, 05 Nov 2026 04:22:05 GMT'), {
      federationKeys: [{ hubId: hub, publicKey: k('K3').publicKey, history: succession }],
    });
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.detail).toMatch(/not an RFC 3339 instant/);
  });

  it('a pin the history does not list sits beside the history and is trusted on its own', () => {
    // `stranger` stands in for a key from before a change made with neither
    // predecessor setting: no statement in the history names it.
    const strangerMsg = exportUnder(stranger, '2026-11-05T04:21:00.000Z');
    const pins = [
      { hubId: hub, publicKey: k('K3').publicKey, history: succession },
      { hubId: hub, publicKey: stranger.publicKey },
    ];
    expect(verifyAuditExport(strangerMsg, { federationKeys: pins }).federationWire).toEqual({ present: 1, verified: 1, failed: 0, afterRetirement: 0 });
    // The history still walks from the listed pin.
    expect(verifyAuditExport(exportUnder(k('K1'), '2026-11-05T04:22:02.000Z'), { federationKeys: pins }).valid).toBe(true);
    // Without the second pin the stranger's message is not trusted.
    expect(verifyAuditExport(strangerMsg, { federationKeys: [pins[0]!] }).valid).toBe(false);
  });

  it('a hub whose pins the history lists none of is refused, naming each pin', () => {
    expect(() => buildFederationKeyRegistry([
      { hubId: hub, publicKey: stranger.publicKey, history: succession },
      { hubId: hub, publicKey: k('K4').publicKey },
    ])).toThrow(/federationKeys\[0\] \([0-9a-f]{16}\), federationKeys\[1\] \([0-9a-f]{16}\)/);
  });
});

describe('a message sealed under an ML-DSA-87 or ES384 federation key', () => {
  const P384_ORDER = BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');
  const HUB = 'hub-pq';

  /** Sign as a Server from 4.0.0 does: the key's own algorithm, ES384 as low-S r||s. */
  function rawSign(key: TestKey, input: string): Buffer {
    const priv = { key: Buffer.from(key.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
    if (key.alg !== 'ES384') return sign(null, Buffer.from(input, 'utf8'), priv);
    const sig = sign('sha384', Buffer.from(input, 'utf8'), { ...priv, dsaEncoding: 'ieee-p1363' });
    const s = BigInt(`0x${sig.subarray(48).toString('hex')}`);
    if (s > P384_ORDER / 2n) Buffer.from((P384_ORDER - s).toString(16).padStart(96, '0'), 'hex').copy(sig, 48);
    return sig;
  }
  const spell = (key: TestKey, input: string): string => rawSign(key, input).toString(key.alg === 'Ed25519' ? 'hex' : 'base64url');

  function exportSealedBy(key: TestKey, signature?: (wire: FederationWire) => string) {
    const wire = sealed(sender, body, { senderHubId: HUB, senderPublicKey: key.publicKey });
    wire.signature = signature ? signature(wire) : spell(key, federationSignInput(wire));
    return exportWithWire(vault, AT, projection(wire, { peerHubId: HUB }));
  }
  const check = (key: TestKey, signature?: (wire: FederationWire) => string) =>
    verifyAuditExport(exportSealedBy(key, signature), { federationKeys: { [HUB]: key.publicKey } });

  it.each(['ML-DSA-87', 'ES384'] as const)('verifies a base64url signature under %s', (alg) => {
    const r = check(makeKey(alg));
    expect(r.valid).toBe(true);
    expect(r.federationWire).toMatchObject({ present: 1, verified: 1, failed: 0 });
  });

  it.each([
    ['hex', (key: TestKey) => (w: FederationWire) => rawSign(key, federationSignInput(w)).toString('hex')],
    ['padded base64', (key: TestKey) => (w: FederationWire) => rawSign(key, federationSignInput(w)).toString('base64')],
    ['base64url with a trailing character', (key: TestKey) => (w: FederationWire) => `${spell(key, federationSignInput(w))}A`],
  ])('refuses a signature spelled as %s', (_name, spelled) => {
    const key = makeKey('ML-DSA-87');
    const r = check(key, spelled(key));
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toMatchObject({ code: 'CHAIN_FEDERATION_WIRE_INVALID', detail: expect.stringMatching(/4627 bytes of base64url without padding/) as unknown });
  });

  it('refuses an ES384 signature in its high-S form, which verifies as ECDSA and is not the form a Server signs', () => {
    const key = makeKey('ES384');
    const r = check(key, (w) => {
      const sig = rawSign(key, federationSignInput(w));
      const s = BigInt(`0x${sig.subarray(48).toString('hex')}`);
      Buffer.from((P384_ORDER - s).toString(16).padStart(96, '0'), 'hex').copy(sig, 48);
      return sig.toString('base64url');
    });
    expect(r.valid).toBe(false);
    expect(r.brokenAt?.detail).toMatch(/low S/);
  });

  it('refuses a base64url signature under an Ed25519 key', () => {
    const r = verifyAuditExport(
      exportWithWire(vault, AT, projection({ ...sealed(sender, body), signature: Buffer.alloc(64).toString('base64url') })),
      { federationKeys: { [SENDER_HUB]: sender.publicKey } },
    );
    expect(r.brokenAt?.detail).toMatch(/64 bytes of hex/);
  });

  it('a signature by another key of the same algorithm does not verify', () => {
    const key = makeKey('ML-DSA-87');
    const other = makeKey('ML-DSA-87');
    const r = check(key, (w) => spell(other, federationSignInput(w)));
    expect(r.brokenAt?.detail).toMatch(/does not verify/);
  });

  it('takes ML-DSA-87 and ES384 keys as pins, and no other', () => {
    for (const alg of ['ML-DSA-87', 'ES384'] as const) {
      const key = makeKey(alg);
      expect(normalizeFederationKey(key.publicKey)).toBe(key.publicKey);
    }
    expect(normalizeFederationKey(makeKey('ML-DSA-65').publicKey)).toBeNull();
    expect(normalizeFederationKey(makeKey('ES256').publicKey)).toBeNull();
  });

  describe('with a key history that crosses algorithms', () => {
    const digestOf = (key: TestKey) => createHash('sha256').update(Buffer.from(key.publicKey, 'base64')).digest('hex');
    const old = makeKey('Ed25519');
    const next = makeKey('ML-DSA-87');
    const HANDOVER = '2026-12-01T00:00:00.000000Z';
    const DOMAIN = 'agledger.federation.key-statement.v1';
    const statementOf = (payload: Record<string, unknown>, subject: TestKey, predecessor: TestKey | null, id: string) => {
      const text = canonicalizeJson(payload);
      return {
        id,
        kind: payload['typ'] as string,
        payload: text,
        subjectSignature: spell(subject, `${DOMAIN}:${text}`),
        predecessorSignature: predecessor === null ? null : spell(predecessor, `${DOMAIN}:${text}`),
      };
    };
    const history: FederationKeyHistoryDocument = {
      hubId: HUB,
      statementDomain: DOMAIN,
      statements: [
        statementOf({ typ: 'genesis', hubId: HUB, subject: { publicKey: old.publicKey, spkiSha256: digestOf(old), activatedAt: null } }, old, null, 's1'),
        statementOf({
          typ: 'succession',
          hubId: HUB,
          subject: { publicKey: next.publicKey, spkiSha256: digestOf(next), activatedAt: HANDOVER },
          predecessor: { publicKey: old.publicKey, spkiSha256: digestOf(old), retiredAt: HANDOVER },
        }, next, old, 's2'),
      ],
    };

    it('links an Ed25519 key to its ML-DSA-87 successor: the old half signs in hex, the new in base64url', () => {
      const keys = buildFederationKeyRegistry([{ hubId: HUB, publicKey: next.publicKey, history }]).get(HUB)!;
      expect(keys.map((k) => k.publicKey).toSorted()).toEqual([old.publicKey, next.publicKey].toSorted());
      expect(keys.find((k) => k.publicKey === old.publicKey)).toMatchObject({ retiredAt: HANDOVER });
    });

    it('verifies a hex-signed message from before the handover under the pin on the new key', () => {
      const wire = sealed(old, body, { senderHubId: HUB, timestamp: '2026-11-20T00:00:00.000Z' });
      wire.signature = spell(old, federationSignInput(wire));
      const r = verifyAuditExport(exportWithWire(vault, AT, projection(wire, { peerHubId: HUB })), {
        federationKeys: [{ hubId: HUB, publicKey: next.publicKey, history }],
      });
      expect(r.valid).toBe(true);
      expect(r.federationWire).toMatchObject({ verified: 1 });
    });

    it('refuses a history whose ML-DSA-87 half is spelled in hex', () => {
      const altered = structuredClone(history) as { statements: Array<{ subjectSignature: string }> };
      altered.statements[1]!.subjectSignature = Buffer.from(altered.statements[1]!.subjectSignature, 'base64url').toString('hex');
      expect(() => buildFederationKeyRegistry([{ hubId: HUB, publicKey: next.publicKey, history: altered as unknown as FederationKeyHistoryDocument }]))
        .toThrow(/subjectSignature does not verify/);
    });
  });
});

describe('signatures a Server before 4.0.0 returned to its peer', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const signerPublicKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const hex = (input: string) => edSign(null, Buffer.from(input, 'utf8'), privateKey).toString('hex');
  const claim = { recordId: 'r1', outcome: 'accept', recommendation: 'SETTLE', outcomeHash: 'ab'.repeat(32), state: 'FULFILLED', performerHubId: 'hub-b', validUntil: '2026-11-01T00:00:00.000Z' };

  it('verifies an Ed25519 counter-signature in hex, and fails an edited claim or signature', () => {
    const counterSignature = hex(`agledger.federation.co-sign.v1:${canonicalizeJson(claim)}`);
    expect(verifyFederationCoSign({ claim, counterSignature, signerPublicKey })).toEqual({ state: 'ok' });
    expect(verifyFederationCoSign({ claim: { ...claim, outcome: 'reject' }, counterSignature, signerPublicKey })).toMatchObject({ state: 'invalid', code: 'FEDERATION_SIGNATURE_INVALID' });
    const flipped = (counterSignature[0] === '0' ? '1' : '0') + counterSignature.slice(1);
    expect(verifyFederationCoSign({ claim, counterSignature: flipped, signerPublicKey })).toMatchObject({ state: 'invalid' });
    // The one spelling under an Ed25519 key is hex: base64url of the same bytes is refused.
    expect(verifyFederationCoSign({ claim, counterSignature: Buffer.from(counterSignature, 'hex').toString('base64url'), signerPublicKey })).toMatchObject({ state: 'invalid' });
  });

  it('verifies an Ed25519 acknowledgement in hex, and not as another kind', () => {
    const ack = { kind: 'ack', recordId: 'r1', value: 'FULFILLED', serverTimestamp: '2026-11-01T00:00:00.000Z' };
    const serverSignature = hex(`agledger.federation.ack.v1:ack:r1:FULFILLED:2026-11-01T00:00:00.000Z`);
    expect(verifyFederationAck({ ...ack, serverSignature, signerPublicKey })).toEqual({ state: 'ok' });
    expect(verifyFederationAck({ ...ack, kind: 'signal', serverSignature, signerPublicKey })).toMatchObject({ state: 'invalid', code: 'FEDERATION_SIGNATURE_INVALID' });
  });
});
