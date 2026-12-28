import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyText, level, rows, search, sourceNotes, when } from '../src/view.js';

const rules = [
  { id: 'a', name: 'Disk read error', category: 'disk', severity: 'critical', description: 'The disk', recommendation: 'Check SMART', pattern: 'read error' },
  { id: 'h', name: 'Regulatory database', category: 'kernel', severity: 'info', harmless: true, description: 'Wireless', recommendation: 'Nothing', pattern: 'regulatory' },
];
const finding = (rule_id, severity, extra = {}) => ({ id: rule_id, rule_id, severity, last_seen: '2026-12-27T10:00:00Z', ...extra });

test('rows put the heaviest first and hide what was asked to be hidden', () => {
  const found = [finding('h', 'info', { harmless: true }), finding('a', 'critical'), finding('b', 'warning', { acknowledged: true })];
  assert.deepEqual(rows(found, rules, []).map((r) => r.id), ['a', 'h']);
  assert.deepEqual(rows(found, rules, [], { harmless: false, acknowledged: true }).map((r) => r.id), ['a', 'b']);
  assert.deepEqual(rows(found, rules, ['a']).map((r) => r.id), ['h']);
  assert.equal(rows(found, rules, [])[0].rule.name, 'Disk read error');
  assert.deepEqual(rows(undefined, undefined, undefined), []);
});

test('harmless outranks the severity', () => {
  assert.equal(level({ severity: 'critical', harmless: true }).key, 'harmless');
  assert.equal(level({ severity: 'nonsense' }).key, 'info');
});

test('search wants every word', () => {
  assert.deepEqual(search(rules, 'disk smart').map((r) => r.id), ['a']);
  assert.deepEqual(search(rules, 'disk wireless'), []);
  assert.equal(search(rules, '').length, 2);
  assert.equal(search(rules, null).length, 2);
});

test('an empty table says what was checked and when', () => {
  const status = { enabled: true, scanned: '2026-12-27T10:00:00Z', rules: 121, sources: [{ name: 'syslog' }] };
  assert.match(emptyText(status, 0), /121 known errors were looked for in 1 log\(s\), last at 2026-/);
  assert.match(emptyText(status, 2), /2 finding\(s\) are hidden/);
  assert.match(emptyText({ ...status, scanned: undefined }, 0), /No log has been checked/);
  assert.match(emptyText({ ...status, enabled: false }, 0), /switched off/);
  assert.match(emptyText({ ...status, sources: [] }, 0), /nothing could be checked/);
  assert.match(emptyText(null, 0), /Reading/);
});

test('logs that were not read in full are named', () => {
  assert.deepEqual(sourceNotes([{ name: 'syslog' }, { name: 'docker', left: 10 }]), []);
  assert.equal(sourceNotes([{ name: 'api', error: 'no', skipped: 2 ** 21 }]).length, 2);
  assert.equal(when('nonsense'), '');
});
