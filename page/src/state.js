// The page's handling of what it sends and receives, apart from the view, so it can be tested.
export const copy = (v) => JSON.parse(JSON.stringify(v));

// What is saved is what was sent: the form may change while the request runs.
export async function saveDraft(store, send) {
  const hours = Math.round(Number(store.draft.notify_cooldown_hours));
  store.draft.notify_cooldown_hours = hours >= 1 && hours <= 168 ? hours : 6;
  const sent = copy(store.draft);
  await send(copy(sent));
  store.saved = sent;
}

// Mutes or unmutes one entry, saved at once; the form's other choices stay as they are.
export async function toggleMute(store, id, send) {
  const on = !store.saved.muted.includes(id);
  const change = (list) => (on ? [...new Set([...list, id])] : list.filter((m) => m !== id));
  const sent = copy({ ...store.saved, muted: change(store.saved.muted) });
  await send(copy(sent));
  store.saved = sent;
  store.draft.muted = change(store.draft.muted);
}

// Runs fetch and hands its answer to apply, unless a later call has answered already.
export function latest(fetch, apply) {
  let asked = 0;
  let answered = 0;
  return async () => {
    const mine = ++asked;
    const value = await fetch();
    if (mine > answered) {
      answered = mine;
      apply(value);
    }
  };
}

// The saved settings; if MOS cannot give them, the defaults and a sentence that says so.
export async function readSettings(get) {
  const defaults = { enabled: true, notify: 'off', notify_cooldown_hours: 6, muted: [], containers: [] };
  try {
    const s = { ...defaults, ...(await get()) };
    return { settings: { ...s, muted: s.muted || [], containers: s.containers || [] }, problem: '' };
  } catch (e) {
    return {
      settings: defaults,
      problem: `The saved settings could not be read (${e.message}). The form shows the defaults: the logs are checked, `
        + 'notifications are off, no container is read and no error is muted. Save writes what the form shows over the old file.',
    };
  }
}

// Loads the page, then follows; also after a load that failed, which follow tries again.
export async function start(load, follow) {
  try {
    await load();
  } finally {
    follow();
  }
}
