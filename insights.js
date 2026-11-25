// Community insights for the dashboard: per server and day, joins, leaves, messages (per channel) and active members.
// { guildId: { "YYYY-MM-DD": { joins, leaves, messages, channels: { id: n }, active: [userIds] } } }, kept 90 days.
import { readFileSync, writeFileSync } from 'node:fs';

export const INSIGHT_FILE = process.env.ONYX_INSIGHT_FILE ?? new URL('./insights.json', import.meta.url);
const KEEP_DAYS = 90;
let data = (() => { try { return JSON.parse(readFileSync(INSIGHT_FILE, 'utf8')); } catch { return {}; } })();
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
}

/** Write pending changes, dropping days older than KEEP_DAYS. */
export function flush() {
  if (!dirty) return;
  const oldest = dayKey(Date.now() - KEEP_DAYS * 86400e3);
  for (const g of Object.values(data)) for (const d of Object.keys(g)) if (d < oldest) delete g[d];
  writeFileSync(INSIGHT_FILE, JSON.stringify(data));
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
