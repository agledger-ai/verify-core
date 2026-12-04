import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { NODE_FLOOR, belowFloorNotice, runtimeBelowFloor } from '../primitives.js';
import { verifyAuditExport } from '../audit-export.js';
import { load } from './export-fixtures.js';

const as = (version: string): void => {
  vi.spyOn(process, 'version', 'get').mockReturnValue(version);
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the Node.js floor', () => {
  it('is the floor package.json declares', () => {
    const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { engines: { node: string } };
    expect(pkg.engines.node).toBe(`>=${NODE_FLOOR}`);
  });

  it.each(['v24.0.0', 'v24.5.0', 'v24.5.9', 'v22.20.0'])('%s is below it', (version) => {
    as(version);
    expect(runtimeBelowFloor()).toEqual({ belowFloor: true, nodeVersion: version, floor: NODE_FLOOR });
  });

  it.each(['v24.6.0', 'v24.22.3', 'v25.0.0', 'v26.1.0'])('%s is not', (version) => {
    as(version);
    expect(runtimeBelowFloor()).toBeNull();
  });

  it('marks a result reached below it, and only there', () => {
    expect(verifyAuditExport(load('valid.json'))).not.toHaveProperty('runtime');
    as('v24.5.0');
    const result = verifyAuditExport(load('valid.json'));
    expect(result.runtime).toEqual({ belowFloor: true, nodeVersion: 'v24.5.0', floor: NODE_FLOOR });
    expect(belowFloorNotice(result.runtime!)).toMatch(/^This Node\.js runtime \(v24\.5\.0\) does not compute ML-DSA.*Node\.js 24\.6\.0 or later/);
  });
});
