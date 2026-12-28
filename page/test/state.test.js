import assert from 'node:assert/strict';
import test from 'node:test';
import { latest, readSettings, saveDraft, start, toggleMute } from '../src/state.js';

const gate = () => {
  let open;
  const wait = new Promise((r) => { open = r; });
  return { open, wait };
};
const settings = () => ({ enabled: true, notify: 'off', notify_cooldown_hours: 6, muted: [], containers: [] });

test('what counts as saved is what was sent, not what was typed meanwhile', async () => {
  const store = { draft: settings(), saved: settings() };
  const g = gate();
  let sent;
  const done = saveDraft(store, (s) => { sent = JSON.stringify(s); return g.wait; });
  store.draft.notify = 'critical';
  g.open();
  await done;
  assert.equal(store.saved.notify, 'off');
  assert.equal(store.draft.notify, 'critical');
  assert.equal(JSON.parse(sent).notify, 'off');
});

test('a cooldown out of range is sent as the default', async () => {
  const store = { draft: { ...settings(), notify_cooldown_hours: 999 }, saved: settings() };
  await saveDraft(store, async () => {});
  assert.equal(store.saved.notify_cooldown_hours, 6);
});

test('muting keeps the other unsaved choices of the muted list', async () => {
  const store = { draft: { ...settings(), muted: ['typed'] }, saved: settings() };
  await toggleMute(store, 'a', async () => {});
  assert.deepEqual(store.saved.muted, ['a']);
  assert.deepEqual(store.draft.muted, ['typed', 'a']);
  await toggleMute(store, 'a', async () => {});
  assert.deepEqual(store.draft.muted, ['typed']);
});

test('an older answer does not replace a newer one', async () => {
  const gates = [gate(), gate()];
  let n = 0;
  let shown;
  const refresh = latest(async () => { const i = n++; await gates[i].wait; return i; }, (v) => { shown = v; });
  const first = refresh();
  const second = refresh();
  gates[1].open();
  await second;
  gates[0].open();
  await first;
  assert.equal(shown, 1);
});

test('settings that cannot be read give the defaults and say so', async () => {
  const r = await readSettings(async () => { throw new Error('Error reading settings: bad JSON'); });
  assert.equal(r.settings.notify, 'off');
  assert.match(r.problem, /notifications are off/i);
  assert.match(r.problem, /bad JSON/);
});

test('the page follows even when its first load fails, and loads then', async () => {
  let follows = 0;
  await start(async () => { throw new Error('no answer'); }, () => { follows++; }).catch(() => {});
  assert.equal(follows, 1);
});
