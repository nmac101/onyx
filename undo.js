// %u: undo the invoking mod's last action in this server (again for the one before, and so on).
// %u <user>: undo the newest action on that user, whoever did it; with none, lift their current timeout or ban.
// %u <user> <number…>: undo those warnings, as numbered by %l.
// Kicks and purges can't be undone: %u says so and drops them from the history.
import { PermissionFlags } from '@fluxerjs/core';
import { readJson, writeJson } from './store.js';
import { ACTION_FILE, COMMANDS, NOTE_FILE, parseDuration, WARN_FILE, topRole, unlogAction } from './bot.js';
import { isPaused, pauseCommand } from './pause.js';
import { undoSlowmode } from './slowmode.js';
import { removeViolation } from './violations.js';
import { userTag } from './notify.js';
import { cancelRoles } from './timers.js';

// Saved to a file so %u works after a restart: { "guild:mod": [{ action, target, tag, at, auto, channel, paused }] }, up to MAX per mod.
export const UNDO_FILE = process.env.ONYX_UNDO_FILE ?? new URL('./undo.json', import.meta.url);
const OLD_NAMES = { c: 'pause', 'c!': 'pause!' }; // records saved before %c became %close
const load = () => { const h = readJson(UNDO_FILE); for (const r of Object.values(h).flat()) r.action = OLD_NAMES[r.action] ?? r.action; return h; };
const save = (h) => writeJson(UNDO_FILE, h, 2);
const MAX = 50;
const UNDOABLE = ['n', 'w', 't', 'b', 'ub', 'ra', 'rr', 'rn'];
const MARKS = ['u', 'dw', 'dn', 'remind', 'report']; // recorded only so an edited command knows it can't be redone; %u skips them

/** Remember an action for %u. */
export function record(guildId, modId, rec) {
  const h = load(), key = `${guildId}:${modId}`;
  const n = Math.max(0, ...Object.values(h).flat().map((r) => r.n ?? 0)) + 1; // order across mods (`at` can tie within a ms)
  h[key] = [...(h[key] ?? []), { ...rec, n }].slice(-MAX);
  save(h);
}

/**
 * %u: undo your own last action. %u <user>: undo the newest note, warn, timeout, ban or unban on that user, by any mod.
 * Returns { text } or { error }.
 */
export async function undoCommand(message, mod, opts, targetId) {
  const guild = message.guild, h = load();
  let key = `${guild.id}:${mod.id}`, i = h[key]?.findLastIndex((r) => !MARKS.includes(r.action)) ?? -1;
  if (targetId) {
    i = -1;
    for (const [k, list] of Object.entries(h)) {
      if (!k.startsWith(`${guild.id}:`)) continue;
      list.forEach((r, j) => { if (r.target === targetId && UNDOABLE.includes(r.action) && (i < 0 || r.n > h[key][i].n)) [key, i] = [k, j]; });
    }
    if (i < 0) return liftPunishment(guild, mod, targetId, `${userTag(message.author)}: undo`);
  } else if (i < 0) return { error: '❌ Nothing to undo.' };
  const rec = h[key][i], by = key.slice(guild.id.length + 1);
  if (!mod.permissions.has(PermissionFlags[COMMANDS[rec.action].perm])) return { error: "❌ You don't have the permission to undo that." };
  h[key].splice(i, 1);
  if (!h[key].length) delete h[key];
  save(h);
  return undoRecord(guild, rec, by, `${userTag(message.author)}: undo`, opts);
}

/** %u <user> <number…>: undo those warnings (as numbered by %l), whoever gave them. `nums`: what was typed, e.g. ['2', '#4']. Returns { text } or { error }. */
export async function undoWarnings(message, mod, opts, targetId, nums) {
  const guild = message.guild, target = await guild.members.resolve(targetId).catch(() => null);
  // Same limits as %dw: not your own warnings, nor those of someone at or above you.
  if (targetId === mod.id) return { error: "❌ You can't moderate yourself." };
  if (target && topRole(target) >= topRole(mod)) return { error: '❌ That user is equal to or above you.' };
  const tag = target ? userTag(target.user) : targetId, warns = readJson(WARN_FILE)[`${guild.id}:${targetId}`] ?? [];
  if (!warns.length) return { error: `❌ **${tag}** has no warnings in this server.` };
  const picked = [...new Set(nums.map((n) => Number(n.replace(/^#/, ''))))];
  if (!picked.every((n) => Number.isInteger(n) && n >= 1 && n <= warns.length)) return { error: `❌ Nothing undone: **${tag}**'s warnings are numbered 1 to ${warns.length} (see the log command).` };
  const h = load(), recs = picked.map((n) => {
    const w = warns[n - 1], key = `${guild.id}:${w.by}`;
    const i = h[key]?.findIndex((r) => r.action === 'w' && r.target === targetId && r.at === w.at) ?? -1;
    if (i < 0) return { action: 'w', target: targetId, tag, at: w.at, by: w.by }; // by AutoMod, or too old to be in the history
    const [rec] = h[key].splice(i, 1);
    if (!h[key].length) delete h[key];
    return { ...rec, by: w.by };
  });
  save(h);
  const out = [];
  for (const [i, rec] of recs.entries()) out.push((await undoRecord(guild, rec, rec.by, `${userTag(message.author)}: undo`, opts)).text.replace('the warning', `warning #${picked[i]}`));
  return { text: out.join('\n').slice(0, 2000) };
}

/**
 * Edited command message: undo everything it did (newest first) and forget it. Returns false, undoing nothing,
 * if any of it can't be undone (a kick or purge), so the edit shouldn't be acted on.
 */
export async function undoMessage(guild, msgId, author, opts) {
  const h = load(), key = `${guild.id}:${author.id}`;
  const recs = (h[key] ?? []).filter((r) => r.msg === msgId);
  if (recs.some((r) => !UNDOABLE.includes(r.action) && !['pause', 'pause!', 's', 's!'].includes(r.action))) return false;
  if (!recs.length) return true;
  h[key] = h[key].filter((r) => r.msg !== msgId);
  if (!h[key].length) delete h[key];
  save(h);
  for (const r of recs.reverse()) await undoRecord(guild, r, author.id, `${userTag(author)}: edited the command`, opts).catch((e) => console.error(e));
  return true;
}

async function undoRecord(guild, rec, by, why, opts) {
  if (rec.violation && rec.action !== 'k') removeViolation(rec.violation); // a kick stays, so its violation does too
  const who = `**${rec.tag}**`;
  switch (rec.action) {
    case 'n': {
      const notes = readJson(NOTE_FILE);
      const key = `${guild.id}:${rec.target}`, i = (notes[key] ?? []).findIndex((n) => n.at === rec.at && n.by === by);
      if (i >= 0) { notes[key].splice(i, 1); if (!notes[key].length) delete notes[key]; writeJson(NOTE_FILE, notes, 2); }
      return { text: `↩️ ${i >= 0 ? 'Removed' : 'Already removed:'} the note on ${who}.` };
    }
    case 'w': {
      const warns = readJson(WARN_FILE);
      const key = `${guild.id}:${rec.target}`;
      const i = (warns[key] ?? []).findIndex((w) => w.at === rec.at && w.by === by);
      if (i >= 0) {
        warns[key].splice(i, 1);
        if (!warns[key].length) delete warns[key];
        writeJson(WARN_FILE, warns, 2);
      }
      let extra = '';
      if (rec.auto === 'timeout') extra = await unTimeout(guild, rec.target, why).then(() => ' and lifted the automatic timeout', () => " (couldn't lift the automatic timeout)");
      if (rec.auto === 'ban') extra = await guild.unban(rec.target, why).then(() => ' and lifted the automatic ban', () => " (couldn't lift the automatic ban)");
      if (rec.auto === 'kick') extra = ' (the automatic kick can\'t be undone)';
      else if (rec.autoAt) unlogAction(guild.id, rec.target, rec.autoAt);
      return { text: `↩️ ${i >= 0 ? 'Removed' : 'Already removed:'} the warning for ${who}${extra}.` };
    }
    case 't':
      await unTimeout(guild, rec.target, why);
      unlogAction(guild.id, rec.target, rec.at);
      return { text: `↩️ Lifted the timeout on ${who}.` };
    case 'b':
      await guild.unban(rec.target, why);
      unlogAction(guild.id, rec.target, rec.at);
      return { text: `↩️ Unbanned ${who}.` };
    case 'ub': {
      // The lifted ban was temporary: only for the time it had left, not forever.
      const last = readJson(ACTION_FILE)[`${guild.id}:${rec.target}`]?.findLast((a) => a.action === 'b');
      const left = last?.dur && Math.max(60, Math.round((Date.parse(last.at) + parseDuration(last.dur) - Date.now()) / 1000));
      await guild.ban(rec.target, { reason: why, ...(left && { banDurationSeconds: left }) });
      unlogAction(guild.id, rec.target, rec.at);
      return { text: `↩️ Banned ${who} again.` };
    }
    case 'ra':
    case 'rr': {
      const m = await guild.members.resolve(rec.target);
      for (const id of rec.roles ?? [rec.role]) await (rec.action === 'ra' ? m.roles.remove(id) : m.roles.add(id)); // `role`: one, from before several
      if (rec.at) unlogAction(guild.id, rec.target, rec.at);
      if (rec.action === 'ra') cancelRoles(guild.id, rec.target, rec.roles ?? [rec.role]);
      return { text: `↩️ ${rec.action === 'ra' ? 'Took' : 'Gave'} **${rec.roleName}** ${rec.action === 'ra' ? 'from' : 'back to'} ${who}.` };
    }
    case 'rn':
      await (await guild.members.resolve(rec.target)).edit({ nick: rec.old, reason: why });
      return { text: rec.old ? `↩️ Renamed ${who} back to **${rec.old}**.` : `↩️ Removed the nickname of ${who} again.` };
    case 'pause':
    case 'pause!': {
      // Only flip it back if nobody changed it since.
      const now = rec.action === 'pause' ? isPaused(rec.channel) : isPaused(null, guild.id);
      if (now !== rec.paused) return { text: '↩️ Nothing to undo: the pause was already changed since.' };
      const r = await pauseCommand({ guild, channelId: rec.channel }, rec.action, opts);
      return r.error ? r : { text: `↩️ ${r.text}` };
    }
    case 's':
    case 's!':
      return { text: await undoSlowmode(guild, rec) };
    default: // k, p, p! (purge)
      return { error: `❌ Your last action (${rec.action === 'k' ? `kicking ${who}` : 'a purge'}) can't be undone. Run it again to undo the one before.` };
  }
}

const unTimeout = async (guild, id, why) => (await guild.members.resolve(id)).timeout(null, why);

/** %u <user> with nothing recorded: lift their current timeout or ban instead (e.g. one given by hand or by AutoMod). */
async function liftPunishment(guild, mod, id, why) {
  const nothing = { error: `❌ Nothing to undo for <@${id}>: the bot has no action on them, and they aren't timed out or banned.` };
  const member = await guild.members.resolve(id).catch(() => null);
  if (member) {
    if (!(member.communicationDisabledUntil > new Date())) return nothing;
    if (!mod.permissions.has(PermissionFlags.ModerateMembers)) return { error: "❌ You don't have the permission to undo that." };
    await member.timeout(null, why);
    return { text: `↩️ Lifted the timeout on **${userTag(member.user)}**.` };
  }
  if (!mod.permissions.has(PermissionFlags.BanMembers)) return nothing; // can't even look at the bans
  if (!(await guild.fetchBans()).some((b) => b.user.id === id)) return nothing;
  await guild.unban(id, why);
  return { text: `↩️ Unbanned **${id}**.` };
}
