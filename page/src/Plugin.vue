<template>
  <v-container class="pa-0">
    <v-alert v-if="error" type="error" class="mb-4" closable @click:close="error = ''">{{ error }}</v-alert>
    <v-alert v-if="message" type="info" class="mb-4" closable @click:close="message = ''">{{ message }}</v-alert>

    <v-alert v-if="unreadable" type="error" class="mb-4">{{ unreadable }}</v-alert>
    <v-alert v-for="w in status?.warnings || []" :key="w" type="warning" class="mb-4">{{ w }}</v-alert>

    <v-tabs v-model="tab" color="primary" class="mb-4">
      <v-tab value="findings">Findings</v-tab>
      <v-tab value="known">Known errors</v-tab>
      <v-tab value="settings">Settings</v-tab>
    </v-tabs>

    <template v-if="tab === 'findings'">
      <v-card class="mb-4">
        <v-card-text>
          <p class="mb-3">{{ checked }}
            <Help text="The logs are checked once a minute, and only new lines are read. The findings are kept in memory, as MOS keeps its logs, and start anew after a restart." /></p>
          <div class="d-flex flex-wrap align-center ga-2">
            <v-btn color="primary" :loading="busy" @click="scan">Check now</v-btn>
            <v-btn variant="tonal" :disabled="busy || !status || !status.findings.length" @click="clear">Clear the list</v-btn>
            <Help text="Clear empties this list. Lines already read are not read again, so only new ones come back. No log is changed." />
          </div>
          <div class="d-flex flex-wrap ga-4">
            <span class="d-flex align-center"><v-switch v-model="show.harmless" label="Harmless" color="primary" hide-details density="compact" />
              <Help text="Lines known to do no damage. Default: shown, marked Harmless." /></span>
            <span class="d-flex align-center"><v-switch v-model="show.acknowledged" label="Acknowledged and muted" color="primary" hide-details density="compact" />
              <Help text="Findings you have acknowledged, and those of muted entries. Default: hidden." /></span>
          </div>
          <v-alert v-for="w in notes" :key="w" type="warning" variant="tonal" class="mt-2">{{ w }}</v-alert>
        </v-card-text>
      </v-card>

      <v-card class="mb-4">
        <v-data-table :headers="headers" :items="table" item-value="id" show-expand :items-per-page="25" mobile-breakpoint="sm">
          <template #item.level="{ item }">
            <v-chip :color="LEVELS[item.level].color" size="small" variant="tonal">{{ LEVELS[item.level].title }}</v-chip>
          </template>
          <template #item.name="{ item }">
            <span>{{ item.name }}<span v-if="item.acknowledged" class="text-medium-emphasis"> (acknowledged)</span>
              <span v-if="item.muted" class="text-medium-emphasis"> (muted)</span></span>
          </template>
          <template #item.count="{ item }">{{ item.count }}{{ item.flood ? '+' : '' }}</template>
          <template #item.first_seen="{ item }">{{ when(item.first_seen) }}</template>
          <template #item.last_seen="{ item }">{{ when(item.last_seen) }}</template>
          <template #expanded-row="{ columns, item }">
            <tr>
              <td :colspan="columns.length" class="py-3" style="max-width: 0">
                <template v-if="item.rule">
                  <h4>What it means</h4>
                  <p class="mb-2">{{ item.rule.description }}</p>
                  <h4>What to check</h4>
                  <p class="mb-2">{{ item.rule.recommendation }}<span v-if="item.rule.setting_path"> Where: {{ item.rule.setting_path }}.</span></p>
                  <p class="mb-2 text-medium-emphasis">{{ SURE[item.rule.confidence] }}</p>
                </template>
                <p v-else class="mb-2 text-medium-emphasis">This entry is no longer in the list of known errors.</p>
                <h4>Latest line, from {{ item.log_source }}</h4>
                <pre class="line">{{ item.log_line }}</pre>
                <p v-if="item.flood" class="text-caption text-medium-emphasis">Many different lines of this kind arrived at once, so they share one finding.</p>
                <div class="d-flex flex-wrap ga-2 mt-2">
                  <v-btn variant="tonal" :disabled="busy" @click="ack(item)">{{ item.acknowledged ? 'Show again' : 'Acknowledge' }}</v-btn>
                  <v-btn variant="text" :disabled="busy || !settings || !!unreadable" @click="mute(item.rule_id)">{{ item.muted ? 'Unmute this error' : 'Mute this error' }}</v-btn>
                </div>
                <p class="text-caption text-medium-emphasis mt-1">Acknowledge hides this finding. Mute hides every finding of this kind and never notifies it.</p>
              </td>
            </tr>
          </template>
          <template #no-data>
            <p class="pa-4 text-medium-emphasis">{{ empty }}</p>
          </template>
        </v-data-table>
      </v-card>
    </template>

    <v-card v-else-if="tab === 'known'" class="mb-4">
      <v-card-text>
        <v-text-field v-model="query" label="Search" prepend-inner-icon="mdi-magnify" clearable persistent-hint
          hint="ex. read error, btrfs, samba. Every word must appear" />
        <p class="my-3 text-medium-emphasis">{{ found.length }} of {{ rules.length }} known errors. A line that is not here may still matter.</p>
        <v-alert v-for="r in refused" :key="r.id + r.reason" type="warning" variant="tonal" class="mb-2">Rule {{ r.id }} is not used: {{ r.reason }}</v-alert>
        <v-expansion-panels variant="accordion">
          <v-expansion-panel v-for="r in found" :key="r.id">
            <v-expansion-panel-title>
              <span class="d-flex align-center ga-2 flex-wrap">
                <v-chip :color="level(r).color" size="small" variant="tonal">{{ level(r).title }}</v-chip>
                <span>{{ r.name }}</span>
              </span>
            </v-expansion-panel-title>
            <v-expansion-panel-text>
              <p class="mb-2">{{ r.description }}</p>
              <h4>What to check</h4>
              <p class="mb-2">{{ r.recommendation }}<span v-if="r.setting_path"> Where: {{ r.setting_path }}.</span></p>
              <p class="mb-2 text-medium-emphasis">{{ level(r).about }} {{ SURE[r.confidence] }}</p>
              <h4>Line it looks for (regular expression)</h4>
              <pre class="line">{{ r.pattern }}</pre>
              <p v-if="r.rate" class="text-caption">Counts only when {{ r.rate.count }} such lines arrive within {{ r.rate.seconds }} seconds.</p>
              <p class="text-caption text-medium-emphasis" style="overflow-wrap: anywhere">From: {{ r.source }}</p>
              <v-btn variant="text" :disabled="busy || !settings || !!unreadable" @click="mute(r.id)">{{ isMuted(r.id) ? 'Unmute' : 'Mute' }}</v-btn>
            </v-expansion-panel-text>
          </v-expansion-panel>
        </v-expansion-panels>
      </v-card-text>
    </v-card>

    <v-card v-else-if="settings" class="mb-4">
      <v-card-text>
        <div class="row">
          <label class="name" for="f-enabled">Watch the logs</label>
          <div class="control m">
            <v-switch id="f-enabled" v-model="settings.enabled" color="primary" hide-details density="compact"
              aria-describedby="f-enabled-note" />
            <p id="f-enabled-note" class="note">On, the default: the logs are checked once a minute. Off removes the scheduled
              check, and nothing is read until it is on again.</p>
          </div>
        </div>
        <div class="row">
          <label class="name" for="f-notify">Notify</label>
          <div class="control m">
            <v-select id="f-notify" v-model="settings.notify" :items="notifyItems" variant="outlined" density="compact"
              hide-details aria-describedby="f-notify-note" />
            <p id="f-notify-note" class="note">Sends a MOS notification for a new finding of this weight or worse, ex. Critical
              tells you of a disk error. Default off. It holds the entry's text, not the log line. Harmless and muted entries
              are never notified, nor what the logs held before the first check.</p>
          </div>
        </div>
        <div class="row">
          <label class="name" for="f-cooldown">Notify the same error again after (hours)</label>
          <div class="control xs">
            <v-text-field id="f-cooldown" v-model.number="settings.notify_cooldown_hours" type="number" min="1" max="168"
              variant="outlined" density="compact" hide-details aria-describedby="f-cooldown-note" />
            <p id="f-cooldown-note" class="note">Default 6, from 1 to 168. A repeating error is counted on the page but not
              notified again within this time, so one bad cable does not fill your notifications.</p>
          </div>
        </div>
        <div class="row">
          <label class="name" for="f-containers">Also check these containers' output</label>
          <div class="control l">
            <v-select id="f-containers" v-model="settings.containers" :items="containerItems" multiple chips variant="outlined"
              density="compact" hide-details aria-describedby="f-containers-note" />
            <p id="f-containers-note" class="note">Default none, ex. a media server whose database you care about. Their output
              is read with docker logs: the last 2000 lines when first read, then the new lines, 4 MiB at most per check. Only the entries about containers are applied
              to it, as a container can print any line. {{ containerNote }}</p>
          </div>
        </div>
        <div class="row">
          <label class="name" for="f-muted">Muted errors</label>
          <div class="control l">
            <v-select id="f-muted" v-model="settings.muted" :items="mutedItems" multiple chips variant="outlined"
              density="compact" hide-details aria-describedby="f-muted-note" />
            <p id="f-muted-note" class="note">Default none. A muted error is hidden from the findings and never notified, ex.
              one you have looked into and accept. Mute from a finding or from Known errors; remove one here to see it again.</p>
          </div>
        </div>
        <p class="text-caption text-medium-emphasis mt-3">Your own entries go in
          /boot/optional/plugins/lookout/custom-rules.json, in the same form as the shipped ones; see the README. Nothing is
          sent off the server.</p>
      </v-card-text>
      <v-card-actions class="flex-wrap">
        <v-btn color="primary" :disabled="busy" @click="save">Save</v-btn>
        <span class="text-caption text-medium-emphasis ml-2">Writes the settings to the flash drive and sets the schedule.</span>
      </v-card-actions>
    </v-card>
  </v-container>
</template>

<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue';
import { getSettings, lookout, saveSettings } from './api.js';
import { latest, readSettings, saveDraft, start, toggleMute } from './state.js';
import { emptyText, level, LEVELS, rows, search, sourceNotes, SURE, when } from './view.js';
import Help from './Help.vue';

const tab = ref('findings');
const status = ref(null);
const rules = ref([]);
const refused = ref([]);
const settings = ref(null);
const saved = ref({ muted: [] });
const unreadable = ref('');
const containers = ref([]);
const containerNote = ref('');
const query = ref('');
const show = reactive({ harmless: true, acknowledged: false });
const busy = ref(false);
const error = ref('');
const message = ref('');
let timer;
let left = false;

const headers = [
  { title: 'Weight', key: 'level' },
  { title: 'What', key: 'name' },
  { title: 'Times', key: 'count', align: 'end' },
  { title: 'Last seen', key: 'last_seen' },
  { title: 'First seen', key: 'first_seen' },
  { title: 'Log', key: 'log_source' },
];
const notifyItems = [
  { title: 'Off', value: 'off' },
  { title: 'Critical', value: 'critical' },
  { title: 'Warning and critical', value: 'warning' },
];

const table = computed(() => rows(status.value?.findings, rules.value, saved.value.muted, show));
const hidden = computed(() => (status.value?.findings.length || 0) - table.value.length);
const empty = computed(() => emptyText(status.value, hidden.value));
const checked = computed(() => {
  const s = status.value;
  if (!s) return 'Reading the state.';
  if (!s.enabled) return 'Watching is switched off.';
  if (!s.scanned) return 'Not checked since the server started.';
  return `Last checked ${when(s.scanned)}: ${s.sources.map((x) => x.name).join(', ') || 'no log found'}.`;
});
const notes = computed(() => sourceNotes(status.value?.sources));
const found = computed(() => search(rules.value, query.value));
// A chosen container that is gone stays in the list, so it can be taken out.
const containerItems = computed(() => [...new Set([...containers.value, ...(settings.value?.containers || [])])]);
const mutedItems = computed(() => rules.value.map((r) => ({ title: r.name, value: r.id })));
const isMuted = (id) => saved.value.muted.includes(id);

const attempt = async (fn) => {
  error.value = '';
  message.value = '';
  busy.value = true;
  try {
    await fn();
  } catch (e) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
};

// An answer that took long does not replace a newer one.
const refresh = latest(() => lookout('status'), (s) => { status.value = s; });
// The two fields the page's changes work on.
const store = {
  get draft() { return settings.value; },
  get saved() { return saved.value; },
  set saved(v) { saved.value = v; },
};

const loadSettings = async () => {
  const read = await readSettings(getSettings);
  settings.value = read.settings;
  saved.value = JSON.parse(JSON.stringify(read.settings));
  unreadable.value = read.problem;
};

const scan = () => attempt(async () => {
  try {
    const answer = await lookout('scan', '--report');
    if (answer.skipped) message.value = answer.skipped;
  } finally {
    await refresh(); // a failed notification is in the state too
  }
});
const clear = () => attempt(async () => {
  await lookout('clear');
  await refresh();
});
const ack = (item) => attempt(async () => {
  await lookout('ack', item.id);
  await refresh();
});
// Muting saves at once, and only the muted list: other unsaved changes stay unsaved.
const mute = (id) => attempt(() => toggleMute(store, id, saveSettings));
const save = () => attempt(async () => {
  await saveDraft(store, saveSettings);
  unreadable.value = '';
  await lookout('schedule');
  message.value = 'Saved.';
  await refresh();
});

const listContainers = latest(async () => {
  try {
    return { names: (await lookout('containers')).containers };
  } catch (e) {
    return { note: e.message };
  }
}, ({ names, note }) => {
  if (names) containers.value = names;
  containerNote.value = note ?? (names.length ? '' : 'There is no container yet.');
});
watch(tab, (t) => {
  if (t === 'settings') listContainers();
});

// The list follows the checks without a reload.
const follow = async () => {
  if (left) return;
  if (!busy.value && !document.hidden) {
    try {
      if (!rules.value.length) await loadRules();
      await refresh();
    } catch (e) {
      error.value = e.message;
    }
  }
  timer = setTimeout(follow, 30000);
};

const loadRules = async () => {
  const k = await lookout('rules');
  rules.value = k.rules;
  refused.value = k.refused || [];
};

onMounted(() => start(
  () => attempt(async () => {
    await loadSettings();
    await loadRules();
    await refresh();
  }),
  () => { timer = setTimeout(follow, 30000); },
));
onUnmounted(() => {
  left = true;
  clearTimeout(timer);
});
</script>

<style scoped>
/* Text in a tinted box or chip: the tint, border and icon carry the colour, the words are read like any other. */
:deep(.v-alert--variant-tonal .v-alert__content), :deep(.v-chip--variant-tonal .v-chip__content) { color: rgb(var(--v-theme-on-surface)); }
/* One setting a line: name left, field right, the explanation under the field. */
.row {
  display: grid;
  grid-template-columns: minmax(0, 19rem) minmax(0, 1fr);
  gap: 4px 24px;
  max-width: 62rem;
  padding: 10px 0;
  border-bottom: 1px solid color-mix(in srgb, rgb(var(--v-theme-on-surface)) 14%, rgb(var(--v-theme-surface)));
}
.name { font-size: 0.875rem; font-weight: 500; line-height: 1.35; padding-top: 11px; overflow-wrap: anywhere; }
.control { min-width: 0; }
/* the field is as wide as its content needs; the note under it may be wider */
.control.xs > .v-input { max-width: 9rem; }
.control.m > .v-input { max-width: 26rem; }
.control.l > .v-input { max-width: 36rem; }
.note {
  font-size: 0.8125rem;
  line-height: 1.45;
  margin-top: 4px;
  max-width: 36rem;
  overflow-wrap: anywhere;
  color: color-mix(in srgb, rgb(var(--v-theme-on-surface)) 74%, rgb(var(--v-theme-surface)));
}
@media (max-width: 960px) {
  .row { grid-template-columns: minmax(0, 1fr); gap: 2px; }
  .name { padding-top: 0; }
}
.line {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-family: monospace;
  font-size: 0.8rem;
  padding: 8px;
  border-radius: 4px;
  background: color-mix(in srgb, rgb(var(--v-theme-on-surface)) 7%, transparent);
}
</style>
