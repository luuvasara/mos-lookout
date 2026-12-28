// What the page works out from the program's answers. Plain functions, so they can be tested.
export const LEVELS = [
  { value: 0, key: 'harmless', title: 'Harmless', color: 'success', about: 'Known to do no damage. Listed so that you need not look it up.' },
  { value: 1, key: 'info', title: 'Info', color: 'info', about: 'Worth knowing. Nothing needs doing right away.' },
  { value: 2, key: 'warning', title: 'Warning', color: 'warning', about: 'Look at it soon: something does not work or may stop working.' },
  { value: 3, key: 'critical', title: 'Critical', color: 'error', about: 'Look at it now: data or the running system is at risk.' },
];

export const SURE = {
  certain: 'Certain: the line has this one cause.',
  likely: 'Likely: this is the usual cause; others exist.',
  possible: 'Possible: the line has several causes; take this as a place to start.',
};

export const level = (item) => (item.harmless ? LEVELS[0] : LEVELS.find((l) => l.key === item.severity) || LEVELS[1]);

// One table row for each finding, with what its rule says.
export function rows(findings, rules, muted, { harmless = true, acknowledged = false } = {}) {
  const byID = new Map((rules || []).map((r) => [r.id, r]));
  return (findings || [])
    .map((f) => ({ ...f, rule: byID.get(f.rule_id), level: level(f).value, muted: (muted || []).includes(f.rule_id) }))
    .filter((f) => (harmless || !f.harmless) && (acknowledged || !(f.acknowledged || f.muted)))
    .sort((a, b) => b.level - a.level || Date.parse(b.last_seen) - Date.parse(a.last_seen));
}

// Every word of the query must be somewhere in the entry.
export function search(rules, query) {
  const words = String(query || '').toLowerCase().split(/\s+/).filter(Boolean);
  return (rules || [])
    .filter((r) => {
      const text = [r.id, r.name, r.category, r.description, r.recommendation, r.setting_path, r.pattern].join(' ').toLowerCase();
      return words.every((w) => text.includes(w));
    })
    .sort((a, b) => level(b).value - level(a).value || a.name.localeCompare(b.name));
}

export function when(iso) {
  const t = new Date(iso);
  if (!iso || Number.isNaN(t.getTime())) return '';
  const two = (n) => String(n).padStart(2, '0');
  return `${t.getFullYear()}-${two(t.getMonth() + 1)}-${two(t.getDate())} ${two(t.getHours())}:${two(t.getMinutes())}`;
}

// What an empty table says: whether anything was checked, what and when.
export function emptyText(status, hidden) {
  if (!status) return 'Reading the findings.';
  if (!status.enabled) return 'Watching is switched off, so no log is checked. Switch it on under Settings.';
  if (!status.scanned) return 'No log has been checked since the server started. The first check runs within a minute; Check now does it at once.';
  if (hidden) return `Nothing to show. ${hidden} finding(s) are hidden because they are harmless, muted or acknowledged; use the switches above.`;
  if (!status.sources.length) return `No log file was found at ${when(status.scanned)}, so nothing could be checked. MOS keeps its logs under /var/log.`;
  return `No known error found. ${status.rules} known errors were looked for in ${status.sources.length} log(s), last at ${when(status.scanned)}. This does not prove that nothing is wrong: only known lines are recognised.`;
}

// Logs that could not be read, or not in full.
export function sourceNotes(sources) {
  const mib = (n) => `${(n / 2 ** 20).toFixed(1)} MiB`;
  return (sources || []).flatMap((s) => [
    ...(s.error ? [`${s.name}: ${s.error}`] : []),
    ...(s.skipped ? [`${s.name}: ${mib(s.skipped)} of old lines were left out, as the log was too far ahead.`] : []),
    ...(s.left > 2 ** 20 ? [`${s.name}: ${mib(s.left)} still to read; it goes on at the next check.`] : []),
  ]);
}
