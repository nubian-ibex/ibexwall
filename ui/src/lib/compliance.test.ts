import { describe, expect, it } from 'vitest';
import { answersFor, endOfDay, failing } from './compliance';

describe('compliance helpers', () => {
  it('turns a day into the last second of that day in UTC', () => {
    expect(endOfDay('2027-01-31')).toBe(Date.UTC(2027, 0, 31, 23, 59, 59) / 1000);
  });

  it('refuses what is not a real day', () => {
    for (const bad of ['', '2027-1-1', '2027-02-30', '2027-13-01', 'tomorrow', '2027-01-31x']) {
      expect(endOfDay(bad), bad).toBeNull();
    }
    expect(endOfDay('2028-02-29')).not.toBeNull();
  });

  it('offers an answer only where a person can give one', () => {
    expect(answersFor('needs_attestation')).toEqual(['attest', 'except']);
    expect(answersFor('non_compliant')).toEqual(['except']);
    expect(answersFor('not_assessed')).toEqual(['except']);
    for (const done of ['compliant', 'excepted', 'not_applicable'] as const) {
      expect(answersFor(done)).toEqual([]);
    }
  });

  it('lists the checks that failed', () => {
    const control = {
      control_id: 'c',
      title: 't',
      status: 'non_compliant' as const,
      doc: '',
      checks: [
        { id: 'a', severity: 'low' as const, outcome: 'fail' as const },
        { id: 'b', severity: 'low' as const, outcome: 'pass' as const },
      ],
    };
    expect(failing(control).map((c) => c.id)).toEqual(['a']);
    expect(failing({ ...control, checks: undefined })).toEqual([]);
  });
});
