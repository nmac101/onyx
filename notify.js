// Notifications for the web UI: possible ban evasion, impersonation of staff, returning members with a history, raids.
// Per community: { guildId: [{ type, user, other, text, at, read }] }, newest last, up to KEEP.
import { PermissionFlags } from '@fluxerjs/core';
import { readJson as loadJson, writeJson } from './store.js';
import { ACTION_FILE, WARN_FILE } from './bot.js';
import { visibleTo } from './purge.js';

export const NOTIFY_FILE = process.env.ONYX_NOTIFY_FILE ?? new URL('./notifications.json', import.meta.url);
const KEEP = 500;
const RAID_JOINS = 10, RAID_MS = 60e3, RAID_QUIET = 10 * 60e3; // 10 joins in a minute; then quiet for 10 minutes
const REACT_MSGS = 10, REACT_MS = 60e3; // reactions on 10 different messages in a minute; then quiet for RAID_QUIET

export const loadNotifications = (guildId) => loadJson(NOTIFY_FILE)[guildId] ?? [];
export const saveNotifications = (guildId, list) => writeJson(NOTIFY_FILE, { ...loadJson(NOTIFY_FILE), [guildId]: list.slice(-KEEP) }, 2);
export function notify(guildId, n) {
  saveNotifications(guildId, [...loadNotifications(guildId), { ...n, at: new Date().toISOString(), read: false }]);
}

/** A member's names: username, display name, nickname. */
export const namesOf = (m) => [...new Set([m?.user?.username, m?.user?.globalName, m?.nick].filter(Boolean))];

// Look-alike folding: accents, case, leetspeak, l/I, rn/m, and anything that isn't a letter or digit.
const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', '@': 'a', $: 's', '!': 'i', '|': 'i' };
export const fold = (s) => String(s ?? '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase()
  .replace(/[0134578@$!|]/g, (c) => LEET[c]).replace(/l/g, 'i').replace(/rn/g, 'm').replace(/[^a-z0-9]/g, '');
/** Same name once folded (3+ characters), or one letter added, removed or changed (5+ characters). */
export function similar(x, y) {
  const a = fold(x), b = fold(y);
  if (a.length < 3 || b.length < 3) return false;
  if (a === b) return true;
  if (Math.min(a.length, b.length) < 5 || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (a[i] === b[i]) i++;
  return a.slice(i + 1) === b.slice(i + 1) || a.slice(i) === b.slice(i + 1) || a.slice(i + 1) === b.slice(i);
}
const match = (mine, theirs) => { for (const a of mine) for (const b of theirs) if (similar(a, b)) return [a, b]; return null; };

const joins = new Map(); // guildId -> [join times], for raid detection
const lastRaid = new Map();
const isStaff = (guild, m) => guild.ownerId === m.id || m.user?.bot
  || m.permissions?.has(PermissionFlags.Administrator) || m.permissions?.has(PermissionFlags.ModerateMembers);

const reacts = new Map(); // guildId:userId -> [{ t, msg, ch }], for reaction spam
const lastReactSpam = new Map();
/**
 * A reaction added by `member` (or just `userId` when the member isn't known). Reactions on REACT_MSGS different messages
 * within REACT_MS, across channels normal members (@everyone + `roleId`) can write in, are reaction spam. Staff and bots don't count.
 */
export function checkReaction(guild, member, userId, channelId, messageId, roleId) {
  const ch = guild.channels?.get(channelId);
  if (!ch || (member && isStaff(guild, member)) || guild.ownerId === userId) return;
  if (!visibleTo(guild, ch, roleId?.trim(), PermissionFlags.ViewChannel | PermissionFlags.SendMessages)) return;
  const key = `${guild.id}:${userId}`, now = Date.now();
  const list = [...(reacts.get(key) ?? []).filter((r) => now - r.t < REACT_MS), { t: now, msg: messageId, ch: ch.name }];
  reacts.set(key, list);
  const msgs = new Set(list.map((r) => r.msg));
  if (msgs.size < REACT_MSGS || now - (lastReactSpam.get(key) ?? 0) < RAID_QUIET) return;
  lastReactSpam.set(key, now);
  reacts.delete(key);
  notify(guild.id, { type: 'reaction_spam', user: userId, text: `Reacted to ${msgs.size} different messages in a minute, in ${[...new Set(list.map((r) => `#${r.ch}`))].join(', ')}.` });
}
setInterval(() => { for (const [k, l] of reacts) if (Date.now() - l.at(-1).t > REACT_MS) reacts.delete(k); }, 10 * 60e3).unref();

/** Check a member who joined (`joined`) or changed a name. */
export function checkMember(member, joined) {
  const guild = member.guild, gid = guild.id, mine = namesOf(member);
  if (member.user?.bot) return;
  // shortcut: only staff in the bot's member cache are compared; fetch all members if staff get missed.
  if (!isStaff(guild, member)) {
    for (const s of guild.members.values?.() ?? []) {
      const pair = s.id !== member.id && isStaff(guild, s) && match(mine, namesOf(s));
      if (pair) { notify(gid, { type: 'impersonation', user: member.id, other: s.id, text: `Name "${pair[0]}" looks like "${pair[1]}", a name of a staff member or bot.` }); break; }
    }
  }
  // Ban evasion: looks like someone still banned here (bans logged with names, see logAction).
  const actions = loadJson(ACTION_FILE);
  for (const [key, list] of Object.entries(actions)) {
    const [g, user] = key.split(':');
    if (g !== gid || user === member.id) continue;
    const last = list.filter((a) => a.action === 'b' || a.action === 'ub').at(-1);
    const pair = last?.action === 'b' && match(mine, last.names ?? []);
    if (pair) { notify(gid, { type: 'ban_evasion', user: member.id, other: user, text: `Name "${pair[0]}" looks like "${pair[1]}", the name of a banned user.` }); break; }
  }
  if (!joined) return;
  // Timeouts and kicks Onyx gave by itself don't count: AutoMod's short timeouts, and name-rule kicks that ask them to
  // come back with a better name. Bans and warnings always do, and so does anything a moderator did.
  const bot = member.client?.user?.id ?? guild.members?.me?.id;
  const mineActs = (actions[`${gid}:${member.id}`] ?? []).filter((a) => a.action === 'b' || !bot || a.by !== bot), warns = (loadJson(WARN_FILE)[`${gid}:${member.id}`] ?? []).length;
  const n = (a) => mineActs.filter((x) => x.action === a).length;
  if (warns || n('t') || n('k') || n('b')) {
    notify(gid, { type: 'returning', user: member.id, text: `Joined again. Before: ${warns} warning(s), ${n('t')} timeout(s), ${n('k')} kick(s), ${n('b')} ban(s).` });
  }
  const now = Date.now(), recent = [...(joins.get(gid) ?? []).filter((t) => now - t < RAID_MS), now];
  joins.set(gid, recent);
  if (recent.length >= RAID_JOINS && now - (lastRaid.get(gid) ?? 0) > RAID_QUIET) {
    lastRaid.set(gid, now);
    notify(gid, { type: 'raid', user: member.id, text: `${recent.length} members joined in the last minute.` });
  }
}
