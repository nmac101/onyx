// Things that happen later by themselves: a timed pause ends (%pause 10m), a temporary role is taken back (%ra … 7d), a
// reminder is posted (%remind). Saved to a file, so ones that came due while the bot was offline run when it's back.
import { randomUUID } from 'node:crypto';
import { readJson, writeJson } from './store.js';
import { logAction, parseDuration } from './bot.js';
import { isPaused, pauseCommand } from './pause.js';

// [{ id, type: 'pause' | 'role' | 'remind', guild, at (ms), … }]
export const TIMER_FILE = process.env.ONYX_TIMER_FILE ?? new URL('./timers.json', import.meta.url);
const load = () => readJson(TIMER_FILE, []);
const save = (l) => writeJson(TIMER_FILE, l, 2);
const MAX_MS = 365 * 86400e3, GIVE_UP_MS = 86400e3, MAX_REMINDERS = 25;
export const TICK_MS = 15e3;

/** "2h" -> ms, or null if it isn't a length or is over a year. */
export const timerMs = (str) => { const ms = parseDuration(str); return ms && ms <= MAX_MS ? ms : null; };
export const addTimer = (t) => save([...load(), { id: randomUUID(), ...t }]);
export const stamp = (at) => `<t:${Math.floor(at / 1000)}:R>`;

/** Forget a pending unpause: the channel (or, for pause!, the server) was paused or unpaused again. */
export const cancelUnpause = (guild, name, channel) => save(load().filter((t) => !(t.type === 'pause' && t.guild === guild && t.name === name && (name === 'pause!' || t.channel === channel))));
/** Forget that these roles of a member were temporary. */
export const cancelRoles = (guild, user, roles) => save(load().map((t) => (t.type === 'role' && t.guild === guild && t.user === user ? { ...t, roles: t.roles.filter((r) => !roles.includes(r)) } : t)).filter((t) => t.type !== 'role' || t.roles.length));

const RUN = {
  async pause(client, guild, t, opts) {
    if (t.name === 'pause' && !guild.channels.get(t.channel)) return; // channel deleted
    if (!(t.name === 'pause' ? isPaused(t.channel) : isPaused(null, guild.id))) return; // unpaused by hand
    const r = await pauseCommand({ guild, channelId: t.channel }, t.name, opts);
    if (r.error) throw new Error(r.error);
    await client.channels.send(t.channel, r.text).catch(() => {});
  },
  async role(client, guild, t) {
    const m = await guild.members.resolve(t.user);
    const roles = t.roles.filter((id) => m.roles.roleIds.includes(id) && guild.roles.get(id));
    for (const id of roles) await m.roles.remove(id);
    if (roles.length) logAction(guild.id, t.user, { action: 'rr', roles, roleName: roles.map((id) => guild.roles.get(id).name).join(', '), by: client.user?.id, via: 'Temporary role ended' });
  },
  async remind(client, guild, t) {
    await client.channels.send(t.channel, { content: `⏰ <@${t.user}>, reminder: ${t.text}`.slice(0, 2000), allowedMentions: { users: [t.user] } });
  },
};

let running = false;
/** Run what's due. A failure is tried again for a day, unless Fluxer says it can't be done (no permission, not found). */
export async function runTimers(client, guilds, now = Date.now()) {
  if (running) return;
  running = true;
  try {
    for (const t of load().filter((x) => x.at <= now)) {
      const guild = client.guilds.get(t.guild);
      try {
        if (!guild) throw new Error('community not available');
        await RUN[t.type](client, guild, t, guilds[t.guild] ?? {});
      } catch (e) { // the library wraps some API errors: the status is then on `cause`
        console.error(`timer ${t.type}: ${e.message}`);
        if (![400, 403, 404].includes(e?.statusCode ?? e?.cause?.statusCode) && now - t.at < GIVE_UP_MS) continue;
      }
      save(load().filter((x) => x.id !== t.id)); // read again: others may have been added meanwhile
    }
  } finally { running = false; }
}

/** %remind <when> <text>, %remind (list yours), %remind cancel <number>. Returns { text } or { error }. */
export function remindCommand(guildId, channel, user, args, PREFIX) {
  const mine = load().filter((t) => t.type === 'remind' && t.guild === guildId && t.user === user).sort((a, b) => a.at - b.at);
  if (!args.length) return { text: mine.length ? `⏰ Your reminders:\n${mine.map((t, i) => `${i + 1}. ${stamp(t.at)} in <#${t.channel}>: ${t.text.slice(0, 60)}`).join('\n')}`.slice(0, 2000) : '⏰ You have no reminders.' };
  if (args[0].toLowerCase() === 'cancel') {
    const t = mine[Number(args[1]) - 1];
    if (!t) return { error: `❌ Which one? \`${PREFIX}remind\` lists your reminders; then \`${PREFIX}remind cancel <number>\`.` };
    save(load().filter((x) => x.id !== t.id));
    return { text: `⏰ Reminder cancelled: ${t.text.slice(0, 200)}` };
  }
  const ms = timerMs(args[0]), text = args.slice(1).join(' ').slice(0, 1500);
  if (!ms || !text) return { error: `Usage: \`${PREFIX}remind <when> <text>\`, for example \`${PREFIX}remind 2h check the appeal\` (a year at most).` };
  if (mine.length >= MAX_REMINDERS) return { error: `❌ You already have ${MAX_REMINDERS} reminders. Cancel one with \`${PREFIX}remind cancel <number>\`.` };
  const at = Date.now() + ms;
  addTimer({ type: 'remind', guild: guildId, at, channel, user, text });
  return { text: `⏰ I'll remind you ${stamp(at)}: ${text}` };
}
