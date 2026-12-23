// Community insights for the dashboard: per server and day, joins, leaves, messages (per channel) and active members.
// { guildId: { "YYYY-MM-DD": { joins, leaves, messages, channels: { id: n }, active: [userIds], users: { id: n } } } }, kept 90 days.
import { readJson, writeJson } from './store.js';

export const INSIGHT_FILE = process.env.ONYX_INSIGHT_FILE ?? new URL('./insights.json', import.meta.url);
const KEEP_DAYS = 90;
let data = readJson(INSIGHT_FILE);
let dirty = false;

const dayKey = (t = Date.now()) => new Date(t).toISOString().slice(0, 10); // UTC day
function today(guildId) {
  const g = (data[guildId] ??= {});
  dirty = true;
  return (g[dayKey()] ??= { joins: 0, leaves: 0, messages: 0, channels: {}, active: [] });
}

export const onJoin = (guildId) => { today(guildId).joins++; };
export const onLeave = (guildId) => { today(guildId).leaves++; };
export function onMessage(guildId, channelId, userId) {
  const d = today(guildId);
  d.messages++;
  d.channels[channelId] = (d.channels[channelId] ?? 0) + 1;
  if (!d.active.includes(userId)) d.active.push(userId);
  (d.users ??= {})[userId] = (d.users[userId] ?? 0) + 1;
}

// Staff active time: each message or moderation action counts as IDLE_MS of activity, overlaps merged, so a burst of
// messages a minute apart is that span plus IDLE_MS. Stored per day as `modTime: { userId: ms }`.
export const IDLE_MS = 5 * 60e3;
const lastActive = new Map(); // "guild:user" -> ms of their last activity (in memory; a restart just starts a new span)
export function onModActivity(guildId, userId, t = Date.now()) {
  const key = `${guildId}:${userId}`, last = lastActive.get(key);
  if (last != null && t <= last) return;
  lastActive.set(key, t);
  const m = (today(guildId).modTime ??= {});
  m[userId] = (m[userId] ?? 0) + (last == null ? IDLE_MS : Math.min(t - last, IDLE_MS));
}
// Staff online time: bot.js polls tracked staff's presence every POLL_MS; each poll adds POLL_MS to the UTC hour it ran
// in, for the guild (`pollH`, how long we were watching) and for each staff member online (`onlineH: { userId: [24] }`).
export const POLL_MS = 5 * 60e3;
export function onPresence(guildId, onlineIds, t = Date.now()) {
  const d = today(guildId), h = new Date(t).getUTCHours(), hours = () => Array(24).fill(0);
  (d.pollH ??= hours())[h] += POLL_MS;
  for (const id of onlineIds) ((d.onlineH ??= {})[id] ??= hours())[h] += POLL_MS;
}
/** Staff whose presence to poll: everyone with active or online time in the 90 days kept. */
export const trackedStaff = (guildId) => [...new Set(Object.values(data[guildId] ?? {}).flatMap((d) => [...Object.keys(d.modTime ?? {}), ...Object.keys(d.onlineH ?? {})]))];

/**
 * A staff member's time in ms, { today, week, month, all (the 90 days kept) } for `active` and `online`, and
 * `hours`: per UTC hour, the share (0-1) of the last 30 days' polls they were online in, or null if never polled then.
 */
export function modTime(guildId, userId) {
  const g = data[guildId] ?? {}, from = (days) => dayKey(Date.now() - (days - 1) * 86400e3), sum = (s, n, day) => {
    s.all += n;
    if (day >= from(30)) s.month += n;
    if (day >= from(7)) s.week += n;
    if (day === dayKey()) s.today += n;
  };
  const active = { today: 0, week: 0, month: 0, all: 0 }, online = { ...active }, on = Array(24).fill(0), polled = Array(24).fill(0);
  for (const [day, d] of Object.entries(g)) {
    sum(active, d.modTime?.[userId] ?? 0, day);
    const mine = d.onlineH?.[userId] ?? [];
    sum(online, mine.reduce((a, b) => a + b, 0), day);
    if (day >= from(30)) for (let h = 0; h < 24; h++) { on[h] += mine[h] ?? 0; polled[h] += d.pollH?.[h] ?? 0; }
  }
  return { active, online, hours: on.map((n, h) => (polled[h] ? n / polled[h] : null)) };
}

/** One member's messages: { today, week, month, all (the 90 days kept), since: the first day counted per member, or null }. */
export function userMessages(guildId, userId) {
  const g = data[guildId] ?? {}, from = (days) => dayKey(Date.now() - (days - 1) * 86400e3);
  const s = { today: 0, week: 0, month: 0, all: 0, since: Object.keys(g).filter((d) => g[d].users).sort()[0] ?? null };
  for (const [day, d] of Object.entries(g)) {
    const n = d.users?.[userId] ?? 0;
    s.all += n;
    if (day >= from(30)) s.month += n;
    if (day >= from(7)) s.week += n;
    if (day === dayKey()) s.today += n;
  }
  return s;
}

/** Write pending changes, dropping days older than KEEP_DAYS. */
export function flush() {
  if (!dirty) return;
  const oldest = dayKey(Date.now() - KEEP_DAYS * 86400e3);
  for (const g of Object.values(data)) for (const d of Object.keys(g)) if (d < oldest) delete g[d];
  writeJson(INSIGHT_FILE, data);
  dirty = false;
}
// shortcut: saved once a minute, so up to a minute of counts is lost on a restart; save on SIGTERM if that matters.
setInterval(flush, 60e3).unref();

/** Totals for the last `days` days (including today): { joins, leaves, messages, active, channels: [[id, n]] (busiest first), since }. */
export function summary(guildId, days) {
  const g = data[guildId] ?? {};
  const from = dayKey(Date.now() - (days - 1) * 86400e3);
  const s = { joins: 0, leaves: 0, messages: 0, active: new Set(), channels: {}, since: Object.keys(g).sort()[0] ?? null };
  for (const [day, d] of Object.entries(g)) {
    if (day < from) continue;
    s.joins += d.joins; s.leaves += d.leaves; s.messages += d.messages;
    d.active.forEach((u) => s.active.add(u));
    for (const [c, n] of Object.entries(d.channels)) s.channels[c] = (s.channels[c] ?? 0) + n;
  }
  return { ...s, active: s.active.size, channels: Object.entries(s.channels).sort((a, b) => b[1] - a[1]) };
}

/** Messages per day for the last `days` days, oldest first: [[day, n]]. */
export const daily = (guildId, days) => Array.from({ length: days }, (_, i) => {
  const day = dayKey(Date.now() - (days - 1 - i) * 86400e3);
  return [day, data[guildId]?.[day]?.messages ?? 0];
});
