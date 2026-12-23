// Notifications for the web UI: possible ban evasion, impersonation of staff, returning members with a history, raids.
// Per community: { guildId: [{ type, user, other, text, at, read }] }, newest last, up to KEEP.
import { PermissionFlags, parseUserMention } from '@fluxerjs/core';
import { readJson as loadJson, writeJson } from './store.js';
import { ACTION_FILE, parseDuration, WARN_FILE } from './bot.js';
import { visibleTo } from './purge.js';
import { summary } from './insights.js';

export const NOTIFY_FILE = process.env.ONYX_NOTIFY_FILE ?? new URL('./notifications.json', import.meta.url);
const KEEP = 500;
const RAID_JOINS = 10, RAID_X = 5, RAID_MS = 60e3, RAID_QUIET = 10 * 60e3; // 10 joins in a minute, or 5x the usual rate if higher; then quiet for 10 minutes
const REACT_MSGS = 10, REACT_MS = 60e3; // reactions on 10 different messages in a minute; then quiet for RAID_QUIET

export const loadNotifications = (guildId) => loadJson(NOTIFY_FILE)[guildId] ?? [];
export const saveNotifications = (guildId, list) => writeJson(NOTIFY_FILE, { ...loadJson(NOTIFY_FILE), [guildId]: list.slice(-KEEP) }, 2);
export const NOTIFY_TYPES = { report: '🚩 Reported by a member', ban_evasion: '🚫 Possible ban evasion', impersonation: '🎭 Possible impersonation', returning: '↩️ Returning member', raid: '🌊 Possible raid', reaction_spam: '😵 Reaction spam' };
export const alerts = { post: null }; // (guildId, text): posts in the community's alert channel, set by startBot
export function notify(guildId, n) {
  // A raid names nobody: a command replying to its alert must not hit whoever happened to join last.
  alerts.post?.(guildId, `🔔 **${NOTIFY_TYPES[n.type]}:** ${n.type === 'raid' ? '' : `<@${n.user}> `}${n.text}${n.other ? ` (looks like <@${n.other}>)` : ''}`.slice(0, 2000));
  saveNotifications(guildId, [...loadNotifications(guildId), { ...n, at: new Date().toISOString(), read: false }]);
}

/** How a user is shown: username#1234 (just the username if Fluxer gives no discriminator). */
export const userTag = (u) => (u?.discriminator && u.discriminator !== '0' ? `${u.username}#${u.discriminator}` : u?.username);
const lastReport = new Map(); // "guild:user" -> when, so one member can't flood staff
/**
 * %report [reason] as a reply, or %report <user> [reason]: tell staff (Notifications, and the alert channel). `replied`: the message
 * reported, or null. Returns { text } (for the reporter's DMs) or { error }.
 */
export function reportCommand(message, replied, args, PREFIX) {
  const guild = message.guild, typed = replied ? null : parseUserMention(args[0] ?? ''), user = replied?.author?.id ?? typed;
  if (!user) return { error: `Usage: reply to a message with \`${PREFIX}report [reason]\`, or \`${PREFIX}report <user> [reason]\`.` };
  if (user === message.author.id || replied?.author?.bot || user === message.client.user?.id) return { error: "❌ You can't report yourself or a bot." };
  const key = `${guild.id}:${message.author.id}`, now = Date.now();
  if (now - (lastReport.get(key) ?? 0) < 30e3) return { error: '❌ You just sent a report. Wait 30 seconds before the next one.' };
  lastReport.set(key, now);
  const reason = args.slice(typed ? 1 : 0).join(' ').slice(0, 500) || 'no reason given';
  const link = `${message.client.instance?.endpoints?.webapp ?? 'https://web.fluxer.app'}/channels/${guild.id}/${replied?.channelId ?? message.channelId}/${replied?.id ?? message.id}`;
  notify(guild.id, { type: 'report', user, text: `Reported by ${userTag(message.author)} (${message.author.id}): ${reason}.${replied ? ` Message: "${(replied.content || '(no text)').slice(0, 600)}" ${link}` : ` In <#${message.channelId}>.`}` });
  return { text: `🚩 Thanks, your report was sent to the staff of **${guild.name}**.` };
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
// shortcut: "common" = only letters and spaces, under 8 letters (John, henry, lol); swap for a names list if real ones slip by.
/** A name too common to say who someone is: plain letters, short. Ban evasion skips these; impersonation of staff still checks them. */
export const commonName = (s) => /^[\p{L} ]+$/u.test(String(s ?? '').trim()) && fold(s).length < 8;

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

/** Names impersonation looks for: the owner's, bots', and staff's, or (if `roles`, Settings › Moderation) members' with one of those roles. */
const isProtected = (guild, m, roles) => (roles ? guild.ownerId === m.id || m.user?.bot || m.roles?.roleIds?.some((id) => roles.includes(id)) : isStaff(guild, m));
/** Ban evasion: `names` look like those of someone still banned in `gid` (bans logged with names, see logAction). { user, pair } or null. */
export function banEvasion(gid, userId, names) {
  for (const [key, list] of Object.entries(loadJson(ACTION_FILE))) {
    const [g, user] = key.split(':');
    if (g !== gid || user === userId) continue;
    const last = list.filter((a) => a.action === 'b' || a.action === 'ub').at(-1);
    const over = last?.dur && Date.parse(last.at) + parseDuration(last.dur) < Date.now(); // a temporary ban that ran out
    const pair = last?.action === 'b' && !over && match(names.filter((n) => !commonName(n)), (last.names ?? []).filter((n) => !commonName(n)));
    if (pair) return { user, pair };
  }
  return null;
}
/** Check a member who joined (`joined`) or changed a name (opts: the community's settings). */
export function checkMember(member, joined, opts = {}) {
  const guild = member.guild, gid = guild.id, mine = namesOf(member);
  if (member.user?.bot) return;
  // shortcut: only staff in the bot's member cache are compared; fetch all members if staff get missed.
  const roles = String(opts.impersonationRoles ?? '').match(/\d{15,}/g);
  if (!isStaff(guild, member) && !isProtected(guild, member, roles)) {
    for (const s of guild.members.values?.() ?? []) {
      const pair = s.id !== member.id && isProtected(guild, s, roles) && match(mine, namesOf(s));
      if (pair) { notify(gid, { type: 'impersonation', user: member.id, other: s.id, text: `Name "${pair[0]}" looks like "${pair[1]}", a name of a staff member or bot.` }); break; }
    }
  }
  const ev = banEvasion(gid, member.id, mine);
  if (ev) notify(gid, { type: 'ban_evasion', user: member.id, other: ev.user, text: `Name "${ev.pair[0]}" looks like "${ev.pair[1]}", the name of a banned user.` });
  if (!joined) return;
  const actions = loadJson(ACTION_FILE);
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
  const usual = summary(gid, 7).joins / (7 * 1440); // joins per minute over the last week (insights)
  if (recent.length >= Math.max(RAID_JOINS, RAID_X * usual) && now - (lastRaid.get(gid) ?? 0) > RAID_QUIET) {
    lastRaid.set(gid, now);
    notify(gid, { type: 'raid', user: member.id, text: `${recent.length} members joined in the last minute.` });
  }
}
