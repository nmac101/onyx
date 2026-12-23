import { Client, EmbedBuilder, Events, PermissionFlags, parseUserMention } from '@fluxerjs/core';
import { readJson as loadJson, writeJson } from './store.js';
import { cleanup, onVoiceState, onVoiceSync, parseHubs } from './voice.js';
import { closeIdleTickets, isTicketOwner, ticketOwner, noteTicketReply, onTicketReaction, ticketCommand, TICKET_EMOJI } from './tickets.js';
import { notePost, purge, purgeCommand, visibleTo } from './purge.js';
import { gate } from './ratelimit.js';
import { checkRepos, malCommand, malListCommand } from './reposcan.js';
import { isPaused, pauseCommand } from './pause.js';
import { parseSlow, slowmodeCommand } from './slowmode.js';
import { record, undoCommand, undoWarnings } from './undo.js';
import { addViolation, countViolations } from './violations.js';
import { checkAllNames, checkName, nameTracker, randomName, runAutomod } from './automod.js';
import { checkPastes } from './pastes.js';
import { alerts, banEvasion, checkMember, checkReaction, namesOf, reportCommand, userTag } from './notify.js';
import { modTime, onJoin, onLeave, onMessage, onModActivity, onPresence, POLL_MS, trackedStaff, userMessages } from './insights.js';
import { handleNew, onEdit } from './edits.js';
import { grantable, membersCommand, roleCommand } from './roles.js';
import { AUDIT_KINDS, noteAction, parseAlert, POWER } from './watchdog.js';
import { customScripts, runLua, SCRIPT_TIMEOUT_MS } from './scripts.js';
import { pruneInvites } from './invites.js';
import { backfillRoles, onAuditRoles, roleGivers } from './roleadds.js';
import { onReactionRole, parseReactionRoles } from './reactroles.js';
import { onBulkDelete, onDelete, onEditLog, onMemberLog } from './serverlog.js';
import { addTimer, cancelUnpause, remindCommand, runTimers, stamp, TICK_MS, timerMs } from './timers.js';
import { onWelcome } from './welcome.js';

export const WARN_FILE = process.env.ONYX_WARN_FILE ?? new URL('./warnings.json', import.meta.url);
// Notes (%n): private to mods, shown on the Warnings page: { "guild:user": [{ text, by, at }] }.
export const NOTE_FILE = process.env.ONYX_NOTE_FILE ?? new URL('./notes.json', import.meta.url);
// Custom text commands from the web UI, per community: { guildId: { name: response } }.
export const customCommands = (guildId) => loadJson(CUSTOM_FILE)[guildId] ?? {};
export const CUSTOM_FILE = process.env.ONYX_CUSTOM_FILE ?? new URL('./commands.json', import.meta.url);

// command -> its Lua function in custom scripts, required permission (a PermissionFlags name), usage, description.
// Also shown on the web UI's Documentation and Custom Lua pages. Every command needs a `lua` name (see AGENTS.md).
export const COMMANDS = {
  l: { lua: 'log', perm: 'ModerateMembers', usage: 'l <user>', desc: `Log: shows the user's warnings, timeouts, kicks, bans, unbans, role changes (from commands, AutoMod, automatic actions and Fluxer itself) and private notes in the current channel. In a ticket, {p}l alone shows the ticket's opener. Everyone in that channel can read them, so use a staff channel. Reply to that log with a command (e.g. {p}w spam) to act on the user; the log is then updated to show it.` },
  n: { lua: 'note', perm: 'ModerateMembers', usage: 'n <user> <note>', desc: `Note: saves a private note about the user. Only moderators can read it, with {p}l or on the Moderation history page. The user is not told, and your command is deleted so nothing shows in the channel.` },
  dn: { lua: 'delnote', perm: 'ModerateMembers', usage: 'dn <user> [number]', desc: `Delete note: deletes the user's private note with that number (as numbered by {p}l), or all their notes in this server if no number is given. It can't be undone.` },
  w: { lua: 'warn', perm: 'ModerateMembers', usage: 'w <user> [reason]', desc: `Warn: sends the user a warning by DM and records it. If you use it as a reply to one of their messages, that message is deleted too. Reaching a set number of warnings can trigger an automatic timeout, kick or ban (Settings › Moderation).` },
  t: { lua: 'timeout', perm: 'ModerateMembers', usage: 't <user> [1d|2h|30m] [reason]', desc: `Timeout: stops the user sending messages for a while and tells them by DM. Write the length as a number and a unit: s (seconds), m (minutes), h (hours), d (days) or w (weeks), for example 30m or 1h30m. With no length, the default from Settings › Moderation is used (10m unless changed).` },
  k: { lua: 'kick', perm: 'KickMembers', usage: 'k <user> [reason]', desc: `Kick: removes the user from the server (they can join again), tells them by DM, and deletes the messages they sent in the last 2 hours.` },
  b: { lua: 'ban', perm: 'BanMembers', usage: 'b <user> [7d] [reason]', desc: `Ban: removes the user and stops them joining again, tells them by DM, and deletes the messages they sent in the last 2 hours. With a length before the reason (from 1m to 730d, for example 12h or 7d) Fluxer lifts the ban by itself after that time; without one, the ban is permanent. Also works on someone who has already left.` },
  dw: { lua: 'delwarn', perm: 'ModerateMembers', usage: 'dw <user> [number]', desc: `Delete warning: deletes the user's warning with that number (as numbered by {p}l), or all their warnings in this server if no number is given. Their warning count goes down, so later warnings trigger automatic actions again (Settings › Moderation). It can't be undone.` },
  ub: { lua: 'unban', perm: 'BanMembers', usage: 'ub <user> [reason]', desc: `Unban: removes the ban, so the user can join again.` },
  u: { lua: 'undo', perm: 'ModerateMembers', usage: 'u [user] [number…]', desc: `Undo: reverses the last thing you did with the bot in this server (note, warn, timeout, ban, unban, rename, role change or pause). Use it again to reverse the one before that. With a user (or as a reply to a {p}l log), reverses the newest note, warn, timeout, ban, unban, rename or role change on them, by any mod. If there is none, it lifts their current timeout or ban. With one or more numbers after the user (e.g. {p}u @user 2 4), undoes those warnings, as numbered by {p}l. As a reply to an anti-nuke alert, gives back the roles it removed (only those below your highest role; needs Manage Roles). Kicks and purges can't be reversed.` },
  p: { lua: 'purge', perm: 'ManageMessages', usage: 'p <count> [@user] [#channel|all] [filter]', desc: `Purge: deletes the newest <count> messages (1 to 1000) in this channel. Add @user, or use it as a reply to them, to delete only that user's messages. Add a filter to delete only the newest <count> messages that match it, however old: files (messages with attachments), links (messages with a link or an embed) or "some text" in quotes (messages containing it, in any case). Add #channel to do it in another channel, or the word all to do it in every channel normal members can send messages in (<count> then applies to each channel).` },
  'p!': { lua: 'purge_all', perm: 'Administrator', usage: 'p! [@user] [#channel|all] [filter]', desc: `Purge everything: deletes every message in this channel. Add @user, or use it as a reply to them, to delete only that user's messages. Takes the same filters as {p}p. Add #channel for another channel, or the word all for every channel normal members can send messages in (read-only channels are left alone); with all, the bot first asks you to repeat the command with the word confirm.` },
  pause: { lua: 'pause', perm: 'ManageChannels', usage: 'pause [10m]', desc: `Pause: stops normal members sending messages in this channel. Staff whose own role allows sending can still write. Use it again to unpause. With a length (for example 10m or 2h) it unpauses by itself after that time; on a channel that is already paused, that sets when it ends.` },
  'pause!': { lua: 'pause_all', perm: 'ManageChannels', usage: 'pause! confirm [10m]', desc: `Pause all: pauses every channel normal members can see (the word confirm is required, so it isn't run by accident). Run it again to unpause just those (channels paused with {p}pause stay paused); each goes back to how it was. With a length, like {p}pause, it unpauses them by itself.` },
  remind: { lua: 'remind', perm: 'ModerateMembers', usage: 'remind [when] [text]', desc: `Remind: mentions you in this channel after a while, for example {p}remind 2h check the appeal. With nothing, lists your reminders; {p}remind cancel <number> cancels one.` },
  s: { lua: 'slowmode', perm: 'ManageChannels', usage: 's <length|off> [#channel]', desc: `Slowmode: members must wait this long between messages in this channel, or in the #channel given. Write the length as a number and a unit: s (seconds), m (minutes) or h (hours), up to 6h, for example 10s or 1m30s; off (or 0) turns it off. With no length it shows the current slowmode. Staff with Manage Messages or Manage Channels don't have to wait.` },
  's!': { lua: 'slowmode_all', perm: 'ManageChannels', usage: 's! <length|off>', desc: `Slowmode all: the same in every text channel @everyone can see. Also {p}slowmode all <length|off>.` },
  r: { lua: 'roles', perm: 'ModerateMembers', usage: 'r [user|role]', desc: `Roles: with a user (or as a reply), lists their roles. With a role (its name, ID or @mention), shows its color, position and permissions. With nothing, lists every role in the server.` },
  members: { lua: 'role_members', perm: 'ModerateMembers', usage: 'members <role>', desc: `Role members: lists who has a role (its name, ID or @mention; the start of the name is enough if only one role matches), and how many they are.` },
  ra: { lua: 'role_add', perm: 'ManageRoles', usage: 'ra <user> <role>[, <role>…] [7d]', desc: `Role add: gives the user one or more roles, for good or, with a length at the end (such as 12h or 7d), until that time has passed (each by name, ID or @mention; the start of the name is enough if only one role matches). Separate several with commas, or list mentions/IDs with spaces. Each role must be below your highest role and the bot's. Without Manage Roles, you can still give and take the roles a role grant (Settings › Moderation) allows your role. Also {p}r a and {p}role add.` },
  rr: { lua: 'role_remove', perm: 'ManageRoles', usage: 'rr <user> <role>[, <role>…]', desc: `Role remove: takes one or more roles from the user, like {p}ra. Also {p}r r and {p}role remove.` },
  rn: { lua: 'rename', perm: 'ManageNicknames', usage: 'rn <user> [new name]', desc: `Rename: changes the user's nickname in this server (up to 32 characters). The new name can use {rand} (a random name such as CleverOtter), {display} (their current display name) and {user} (their username), for example {display} (muted). With no new name, their nickname is removed. To also tell them why by DM, put the name in quotes and the reason after it: {p}rn @user "{rand}" Inappropriate name.` },
  rnd: { lua: 'random_rename', perm: 'ManageNicknames', usage: 'rnd <user> [reason]', desc: `Random name: changes the user's nickname to a random name such as CleverOtter, like {p}rn @user {rand}. With a reason, they are also told why by DM. {p}u puts their old nickname back.` },
  mal: { lua: 'malware_scan', perm: 'ModerateMembers', usage: 'mal <repo or .zip link> [-f]', desc: `Onyx Malguard check: scans the executables and scripts in a GitHub repo (default branch and latest release, with its stars, forks and dates), a Codeberg repo or one on another listed Git instance (Settings › Moderation; default branch and latest release), any other Git repo (an https link, e.g. GitLab), a Radicle repo (rad:z… or a link to one) or a ZIP file (a link, or attach one or reply to a message with one) with ClamAV, YARA and VirusTotal, like Malguard does automatically, and shows every file flagged. Nobody is punished. Needs the VirusTotal API key (Settings › Moderation); a new repo can take a few minutes. GitHub, Codeberg and Radicle results are reused for 24 hours; add -f (--force) to scan again anyway.` },
  malw: { lua: 'malware_whitelist', perm: 'ModerateMembers', usage: 'mal whitelist [repo|sha256]', desc: `Malguard whitelist: adds a GitHub repo (github.com/owner/repo) to this server's whitelist, so Malguard never checks or punishes links to it, or a file's SHA-256 hash, so Malguard and {p}mal count that file as clean wherever it turns up (a false positive); run it again to remove it. With nothing, lists the whitelist. Also {p}malw.` },
  malb: { lua: 'malware_blacklist', perm: 'ModerateMembers', usage: 'mal blacklist [repo|sha256]', desc: `Malguard blacklist: adds a GitHub repo (github.com/owner/repo) or a file's SHA-256 hash to this server's blacklist. Messages that link the repo or attach the file (executables and scripts) are deleted, even if Malguard is off; with Malguard on, so are links to repos that contain the file. The author is told by DM and staff are alerted, but nobody is timed out or otherwise punished. Staff are exempt. Run it again to remove it. With nothing, lists the blacklist. Also {p}malb.` },
  // %a is rewritten to the alias's command in handle() before this table is used, so its perm here is only for display.
  a: { lua: 'alias', perm: 'ModerateMembers', usage: 'a <user> <alias> [note]', desc: `Alias: an alias is a short name for an action and its reason, set under Settings › Aliases. Example: if s means "timeout 10m Spamming", then {p}a @user s times the user out for 10 minutes for Spamming. The user and the alias can be in either order, and anything typed after them is added to the reason. You need the permission of the action the alias runs. Short form: {p}as @user.` },
};

// The Lua functions of the commands that aren't in COMMANDS.
export const LUA_OTHER = { help: 'help', to: 'open_ticket', tc: 'close_ticket', tcc: 'close_ticket_completed', tcn: 'close_ticket_not_planned', pin: 'pin_ticket', report: 'report' };
export const BUILTIN = Object.keys(LUA_OTHER);

// Other names for built-in commands: %warn = %w, %m = %t etc.
export const LONG_NAMES = { action: 'a', warn: 'w', note: 'n', log: 'l', history: 'l', kick: 'k', ban: 'b', timeout: 't', mute: 't', m: 't', unban: 'ub', delwarn: 'dw', delnote: 'dn', undo: 'u', purge: 'p', 'purge!': 'p!', slowmode: 's', 'slowmode!': 's!', role: 'r', roles: 'r', rename: 'rn', ren: 'rn', nick: 'rn', randomize: 'rnd', h: 'help' };

/** A nickname from a template: {rand} a random name (CleverOtter), {display} their display name, {user} their username. */
export const nickFrom = (template, member) => String(template ?? '')
  .replace(/\{(rand|display|user)\}/gi, (_, k) => ({ rand: randomName(), display: member.user.globalName || member.user.username, user: member.user.username })[k.toLowerCase()])
  .trim().slice(0, 32); // Fluxer's nickname limit

const UNITS = { s: 1e3, m: 60e3, h: 3600e3, d: 86400e3, w: 604800e3 };

/** "1d", "2h30m", "90s" -> ms, or null. */
export function parseDuration(str) {
  if (!/^(\d+[smhdw])+$/i.test(str ?? '')) return null;
  let ms = 0;
  for (const [, n, u] of str.toLowerCase().matchAll(/(\d+)([smhdw])/g)) ms += Number(n) * UNITS[u];
  return ms || null;
}

const MAX_BAN = 730 * 86400e3; // Fluxer's limits for a temporary ban: 1 minute to 730 days
/** Is `str` a length a temporary ban can have? */
export const isBanLength = (str) => { const ms = parseDuration(str); return ms >= 60e3 && ms <= MAX_BAN; };
/** guild.ban() options for a ban of length `dur` ("7d"), or a permanent one without it. */
export const banOptions = (reason, dur) => ({ reason, deleteMessageSeconds: PURGE_MS / 1000, ...(dur && { banDurationSeconds: parseDuration(dur) / 1000 }) });

/**
 * Split args into { targetId, duration, reason }.
 * Target is the first arg if it's an ID/mention, otherwise the replied-to author.
 */
export function parseArgs(args, replyAuthorId, needsDuration) {
  args = [...args];
  let targetId = args.length ? parseUserMention(args[0]) : null;
  if (targetId) args.shift();
  else targetId = replyAuthorId ?? null;
  let duration = null;
  if (needsDuration) {
    duration = parseDuration(args[0]);
    if (duration) args.shift();
  }
  return { targetId, duration, reason: args.join(' ').trim() || 'No reason provided' };
}

const loadWarns = () => loadJson(WARN_FILE);
const saveWarns = (w) => writeJson(WARN_FILE, w, 2);

export const topRole = (m) => (m.guild.ownerId === m.id ? Infinity : Math.max(0, ...m.roles.cache.map((r) => r.position)));

/** %help: built-in commands (with usage) and custom command names, for anyone with a role. */
export function helpText(PREFIX, guildId) {
  // Compact (message limit 2000): usage + the short name before the description's ':'; details on the web UI Documentation page.
  const lines = Object.values(COMMANDS).map((c) => `\`${PREFIX}${c.usage}\` ${c.desc.split(':')[0]}`);
  const custom = [...new Set([...Object.keys(customCommands(guildId)), ...Object.keys(customScripts(guildId))])].filter((k) => !Object.hasOwn(COMMANDS, k));
  let text = `**Moderation** (needs the matching permission; reply to a message instead of giving <user>; long names such as ${PREFIX}warn and ${PREFIX}ban work too):\n${lines.join('\n')}
**Tickets:** \`${PREFIX}to [user] [subject]\` (also ${PREFIX}ticket open; Moderate Members) opens a private channel with staff (and that user), as does 🎫 on a ticket panel (anyone); in it, \`${PREFIX}tcc [reason]\` (also ${PREFIX}ticket close completed) closes it as completed, \`${PREFIX}tcn [reason]\` (also ${PREFIX}ticket close notplanned) as not planned, DMing the opener (who can also use \`${PREFIX}tc\`); \`${PREFIX}pin [new name]\` (Moderate Members) pins and renames it. \`${PREFIX}help\` (also ${PREFIX}h) shows this.
**Everyone:** \`${PREFIX}report [reason]\` as a reply tells staff about a message.
Aliases: \`${PREFIX}as @user\` = \`${PREFIX}a s @user\`. Chain: \`;\`/\`&\` run both, \`&&\` if it worked, \`||\` if it failed. Add \`-s\` to run it silently, \`-dm\` for its result by DM. More: web UI › Documentation.`;
  if (custom.length) text += `\n**Custom:** ${custom.map((k) => `\`${PREFIX}${k}\``).join(', ')}`;
  return text.length > 2000 ? text.slice(0, 1997) + '...' : text; // message length limit
}

export const PURGE_MS = 2 * 3600e3;

/** A random line of `lines` (one message per line; blank = `fallback`), with {user}, {reason}, {mod} and {action} filled in. */
export function pickMessage(lines, fallback, vars) {
  const list = String(lines ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
  const text = list.length ? list[Math.floor(Math.random() * list.length)] : fallback;
  return text.replace(/\{(user|reason|mod|action)\}/g, (_, k) => vars[k]).slice(0, 2000); // one pass: a {mod} inside a reason stays literal
}

/**
 * Automatic actions, one rule per line: "<warnings> timeout <duration>" (or mute), "<warnings> kick", "<warnings> ban [duration]".
 * Returns { rules: [{ count, action, ms, dur }], errors: [bad lines] }.
 */
export function parseAutoActions(text) {
  const rules = [], errors = [];
  for (const line of String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean)) {
    const m = line.match(/^(\d+)\s+(timeout|mute|kick|ban)(?:\s+(\S+))?$/i);
    const action = m && (m[2].toLowerCase() === 'mute' ? 'timeout' : m[2].toLowerCase());
    const ms = action === 'timeout' ? parseDuration(m[3]) : null;
    if (!m || Number(m[1]) < 1 || (action === 'timeout' ? !ms : m[3] && !(action === 'ban' && isBanLength(m[3])))) errors.push(line);
    else rules.push({ count: Number(m[1]), action, ms, dur: m[3]?.toLowerCase() });
  }
  return { rules, errors };
}

// Timeouts, kicks, bans, unbans and role changes, for %l: { "guild:user": [{ action: 't'|'k'|'b'|'ub'|'ut'|'ra'|'rr', dur, roles, reason, by, at }] }.
// 'ut': timeout removed in Fluxer. 'ra' / 'rr': roles (IDs) given / taken, with no reason.
// Warnings and notes are in their own files.
export const ACTION_FILE = process.env.ONYX_ACTION_FILE ?? new URL('./actions.json', import.meta.url);
/** Log an action for %l; returns its `at`, which unlogAction (undo) uses to find it. */
export function logAction(guildId, userId, entry) {
  const all = loadJson(ACTION_FILE), at = new Date().toISOString();
  (all[`${guildId}:${userId}`] ??= []).push({ ...entry, at });
  writeJson(ACTION_FILE, all, 2);
  return at;
}
// The largest unit that fits, rounded: 3599000 -> 1h (the audit log entry arrives a moment after the timeout starts).
const shortDur = (ms) => { const [u, n] = Object.entries(UNITS).reverse().find(([, n]) => ms >= n * 0.99) ?? ['s', 1e3]; return `${Math.max(1, Math.round(ms / n))}${u}`; };
/** Log timeouts, kicks, bans, unbans and role changes done outside Onyx (Fluxer's own UI, other bots) from an audit log entry. Onyx logs its own where they happen. */
export function logAudit(e, guild, client) {
  if (!e.userId || !e.targetId || e.userId === client.user?.id) return;
  if (e.actionType === 25) { // member role update
    const c = e.changes?.find((x) => x.key === 'roles'), old = c?.oldValue ?? [], now = Array.isArray(c?.newValue) ? c.newValue : null;
    if (!now) return;
    for (const [action, roles] of [['ra', now.filter((r) => !old.includes(r))], ['rr', old.filter((r) => !now.includes(r))]]) {
      if (roles.length) logAction(guild.id, e.targetId, { action, roles, roleName: roles.map((r) => guild.roles?.get?.(r)?.name ?? r).join(', '), by: e.userId });
    }
    return;
  }
  let entry = { 20: { action: 'k' }, 22: { action: 'b' }, 23: { action: 'ub' } }[e.actionType];
  if (e.actionType === 24) {
    const c = e.changes?.find((x) => x.key === 'communication_disabled_until');
    if (!c) return; // another member change (nickname, roles)
    const ms = c.newValue ? Date.parse(c.newValue) - Date.now() : 0;
    entry = ms > 0 ? { action: 't', dur: shortDur(ms) } : { action: 'ut' };
  }
  if (!entry) return;
  const m = guild.members?.get?.(e.targetId), u = m?.user ?? client.users?.get?.(e.targetId);
  const names = m ? namesOf(m) : [...new Set([u?.username, u?.globalName].filter(Boolean))]; // for ban evasion checks
  logAction(guild.id, e.targetId, { ...entry, reason: e.reason || 'No reason provided', by: e.userId, ...(entry.action === 'b' && { names }) });
}
/** A member with a staff role (a moderation/admin permission, as anti-nuke counts them) left or was removed: say so in the anti-nuke alert channel (Action Required). */
export async function staffLeft(member, client, opts) {
  const roles = (member.roles?.roleIds ?? []).map((id) => member.guild.roles?.get?.(id)).filter((r) => r && BigInt(r.permissions?.bitfield ?? 0) & POWER);
  if (!roles.length || !opts.nukeAlert) return; // shortcut: a member missing from the cache arrives without roles and isn't reported
  const content = `🚪 **Staff left:** <@${member.id}> (${userTag(member.user) ?? member.id}) left or was removed from the server. They had: ${roles.map((r) => `**${r.name}**`).join(', ')}.`;
  await client.channels.send(opts.nukeAlert, { content, allowedMentions: { parse: [] } }).catch((e) => console.error(`staff left alert: ${e.message}`));
}
export function unlogAction(guildId, userId, at) {
  const all = loadJson(ACTION_FILE), key = `${guildId}:${userId}`;
  const list = (all[key] ?? []).filter((a) => a.at !== at);
  if (list.length) all[key] = list; else delete all[key];
  writeJson(ACTION_FILE, all, 2);
}

/** Run an automatic action after a warning; returns { text to append to the warn message, applied action or undefined, at (its log entry) }. */
async function autoAction(rule, { target, targetId, guild, dm, by, via }) {
  const why = `Automatic: ${rule.count} warnings`;
  const names = namesOf(target); // before acting: the library forgets a kicked/banned user
  const log = (action) => logAction(guild.id, targetId, { action, dur: rule.dur ?? null, reason: why, by, names, via: `Automatic: ${rule.count} warnings${via ? ` (${via})` : ''}` });
  const able = { timeout: target.moderatable, kick: target.kickable, ban: target.bannable }[rule.action];
  if (!able) return { text: `\n❌ Couldn't apply the automatic ${rule.action} (check my permissions/role position).` };
  try {
    if (rule.action === 'timeout') {
      await target.timeout(rule.ms, why);
      await dm(`🔇 You were automatically timed out in **${guild.name}** for ${rule.dur} (${rule.count} warnings).`);
      return { text: `\n🔇 Automatically timed out for ${rule.dur} (${rule.count} warnings).`, applied: 'timeout', at: log('t') };
    }
    if (rule.action === 'kick') {
      await dm(`👢 You were automatically kicked from **${guild.name}** (${rule.count} warnings).`);
      await target.kick(why);
      await purge(guild, targetId, PURGE_MS);
      return { text: `\n👢 Automatically kicked (${rule.count} warnings).`, applied: 'kick', at: log('k') };
    }
    await dm(`🔨 You were automatically banned from **${guild.name}**${rule.dur ? ` for ${rule.dur}` : ''} (${rule.count} warnings).`);
    await guild.ban(targetId, banOptions(why, rule.dur));
    return { text: `\n🔨 Automatically banned${rule.dur ? ` for ${rule.dur}` : ''} (${rule.count} warnings).`, applied: 'ban', at: log('b') };
  } catch (err) {
    console.error(err);
    return { text: `\n❌ Automatic ${rule.action} failed: ${err.message}` };
  }
}

/** Log a warning, DM the user and run the automatic action it reaches (Settings › Moderation). Used by %w and AutoMod. */
export async function warnMember({ guild, target, targetId, reason, by, dm, autoActions, via }) {
  const warns = loadWarns();
  const list = (warns[`${guild.id}:${targetId}`] ??= []);
  const at = new Date().toISOString();
  list.push({ reason, by, at, ...(via && { via }) }); // via: what did it when by is Onyx ("AutoMod: <rule>", "Malguard")
  saveWarns(warns);
  await dm(`⚠️ You were warned in **${guild.name}**: ${reason}`);
  const rule = parseAutoActions(autoActions).rules.find((r) => r.count === list.length);
  return { at, count: list.length, auto: rule ? await autoAction(rule, { target, targetId, guild, dm, by, via }) : {} };
}

const ACTION_KEYS = { warn: 'w', timeout: 't', mute: 't', kick: 'k', ban: 'b', rename: 'rn' };
// rename's new name: "in quotes" (may have spaces, may be empty: removes the nickname) or one word. [name, rest] or null.
const nickArg = (s) => { const m = s.match(/^"([^"]*)"\s*(.*)$/s) ?? s.match(/^([^\s"]+)\s*(.*)$/s); return m && [m[1], m[2]]; };
/**
 * Aliases, one per line (for %a, and as a reason shortcut in other commands): "s = timeout 10m Spamming", "x! = ban Serious NSFW content", "w = warn Be nice",
 * "n = rename {rand} Bad name". Returns { aliases: Map(alias -> { action: 'w'|'t'|'k'|'b'|'rn', dur, nick, reason }), errors: [bad lines] }.
 */
export function parseActionAliases(text) {
  const aliases = new Map(), errors = [];
  for (const line of String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean)) {
    const [first, ...more] = line.split(';').map((p) => p.trim());
    const m = first.match(/^(\S+?)\s*=\s*(warn|timeout|mute|kick|ban|rename)(?:\s+(.*))?$/i);
    const action = m && ACTION_KEYS[m[2].toLowerCase()];
    let rest = m?.[3]?.trim() ?? '', dur = null, nick = null;
    if (action === 't') [dur, rest] = [rest.split(/\s+/)[0], rest.split(/\s+/).slice(1).join(' ')];
    if (action === 'b' && parseDuration(rest.split(/\s+/)[0])) [dur, rest] = [rest.split(/\s+/)[0], rest.split(/\s+/).slice(1).join(' ')]; // optional: a temporary ban
    if (action === 'rn') [nick, rest] = nickArg(rest) ?? [null, rest];
    if (!m || (action === 't' && !parseDuration(dur)) || (action === 'b' && dur && !isBanLength(dur)) || (action === 'rn' && nick === null)) { errors.push(line); continue; }
    // Escalation, in order: "; timeout 3d; ban; expires 30d" = 2nd violation a 3 day timeout, 3rd and later a ban.
    const steps = [];
    let expires = null, ok = true;
    for (const p of more.filter(Boolean)) {
      const st = p.match(/^(warn|timeout|mute|kick|ban)(?:\s+(\S+))?$/i);
      const ex = p.match(/^expires?\s+(\S+)$/i);
      // A later step has no reason, so all of it is the name: "rename {display} (muted)"; quotes optional.
      const rn = p.match(/^rename\s+(?:"([^"]*)"|([^"]+))$/i), rnNick = rn && (rn[1] ?? rn[2].trim());
      const a = st && ACTION_KEYS[st[1].toLowerCase()];
      if (st && (a === 't' ? parseDuration(st[2]) : !st[2] || (a === 'b' && isBanLength(st[2])))) steps.push({ count: steps.length + 2, action: a, dur: st[2]?.toLowerCase() ?? null });
      else if (rn) steps.push({ count: steps.length + 2, action: 'rn', dur: null, nick: rnNick });
      else if (ex && parseDuration(ex[1]) && expires === null) expires = parseDuration(ex[1]);
      else ok = false;
    }
    if (!ok) { errors.push(line); continue; }
    aliases.set(m[1].toLowerCase(), { action, dur: dur?.toLowerCase() ?? null, ...(action === 'rn' && { nick }), reason: rest.slice(0, 500) || 'No reason provided', steps, expires });
  }
  return { aliases, errors };
}

/** Form rows (aliasName[], aliasScript[] in order) -> { text: "name = script" lines } or { error }. Empty rows are skipped. */
export function aliasesFromRows(names, scripts) {
  const lines = [], seen = new Set();
  for (const [i, n] of names.entries()) {
    const name = n.trim(), script = (scripts[i] ?? '').trim();
    if (!name && !script) continue;
    if (!name || /[\s=]/.test(name)) return { error: `Row ${i + 1}: the alias needs a name with no spaces or "=".` };
    if (!script) return { error: `Row ${i + 1} (${name}): the actions are empty.` };
    if (seen.has(name.toLowerCase())) return { error: `The alias "${name}" is listed twice.` };
    seen.add(name.toLowerCase());
    lines.push(`${name} = ${script}`);
  }
  return { text: lines.join('\n') };
}

/**
 * For an escalating alias (has steps or expires): the step for this user's next violation.
 * Returns { action, dur, nick, n, tag: "(n/steps)", violation } or null when the alias doesn't escalate.
 */
function escalate(a, aliasName, guildId, userId) {
  if (!a.steps.length && !a.expires) return null;
  const key = `${guildId}:${userId}:${aliasName}`;
  const n = countViolations(key, a.expires) + 1;
  const step = a.steps.filter((s) => s.count <= n).at(-1) ?? a; // highest step reached, else the base action
  return { action: step.action, dur: step.dur, nick: step.nick, n, tag: `(${n}/${a.steps.length + 1})`, violation: { key, at: new Date().toISOString(), expires: a.expires } };
}

/**
 * What alias `name` does to this user now, for AutoMod: { action: 'w'|'t'|'k'|'b'|'rn', dur, nick, reason, violation } (escalation
 * counted; store `violation` with addViolation), or null if the alias doesn't exist.
 */
export function resolveAlias(name, guildId, userId, aliasText) {
  const a = parseActionAliases(aliasText).aliases.get(String(name).toLowerCase());
  if (!a) return null;
  const esc = escalate(a, name.toLowerCase(), guildId, userId);
  const step = esc ?? a;
  return { action: step.action, dur: step.dur, nick: step.nick, reason: esc ? `${a.reason} ${esc.tag}` : a.reason, violation: esc?.violation };
}

/**
 * The user card on %l and %r <user>: an embed of who they are, with inline fields. `member` if they're in the server,
 * else `user` (e.g. banned), else just the ID.
 */
export function userCard(guild, userId, member, user = member?.user) {
  const ts = (d, f = 'R') => (d && !isNaN(d) ? `<t:${Math.floor(d.getTime() / 1000)}:${f}>` : 'Unknown');
  const created = new Date(Number(BigInt(userId) >> 22n) + 1420070400000); // Fluxer snowflake epoch
  const key = `${guild.id}:${userId}`, count = (f) => (loadJson(f)[key] ?? []).length;
  const roles = member ? [...member.roles.cache.values()].filter((r) => r.id !== guild.id).sort((a, b) => b.position - a.position) : [];
  const out = member?.communicationDisabledUntil > new Date() ? member.communicationDisabledUntil : null;
  const givers = roleGivers(guild.id, userId); // who gave each role, where known
  const e = new EmbedBuilder()
    .setAuthor({ name: user?.globalName || userTag(user) || userId, ...(member?.displayAvatarURL?.() || user?.displayAvatarURL?.() ? { iconURL: member?.displayAvatarURL?.() || user.displayAvatarURL() } : {}) })
    .addFields(
      { name: 'Username', value: user ? userTag(user) : 'Unknown', inline: true },
      { name: 'Display name', value: user?.globalName || '—', inline: true },
      { name: 'Nickname', value: member?.nick || '—', inline: true },
      { name: 'User ID', value: `\`${userId}\``, inline: true },
      { name: 'Account created', value: `${ts(created, 'D')} (${ts(created)})`, inline: true },
      { name: 'Joined server', value: member ? `${ts(member.joinedAt, 'D')} (${ts(member.joinedAt)})` : 'Not in the server', inline: true },
      { name: `Roles (${roles.length})`, value: roles.slice(0, 10).map((r) => `<@&${r.id}>${givers[r.id] ? ` by <@${givers[r.id].by}>` : ''}`).join('\n').slice(0, 1000) + (roles.length > 10 ? `\n+${roles.length - 10}` : '') || '—', inline: true },
      { name: 'Timed out', value: out ? `Until ${ts(out, 'f')}` : 'No', inline: true },
      { name: 'Record', value: `${count(WARN_FILE)} warning(s), ${count(ACTION_FILE)} action(s), ${count(NOTE_FILE)} note(s)`, inline: true },
    );
  const ev = !user?.bot && banEvasion(guild.id, userId, member ? namesOf(member) : [...new Set([user?.username, user?.globalName].filter(Boolean))]);
  if (ev) e.addFields({ name: '🚫 Possible ban evasion', value: `Name "${ev.pair[0]}" looks like "${ev.pair[1]}", a name of banned <@${ev.user}> (\`${ev.user}\`).` });
  if (user?.bot) e.setFooter({ text: 'Bot account' });
  return e.toJSON();
}
/** %l on staff: what `userId` has done as a moderator here (all time, and the last 30 days), from the warnings, actions and notes logs. */
export function modStatsCard(guild, userId) {
  const since = Date.now() - 30 * 86400e3, mine = [], targets = new Set();
  for (const [file, kind] of [[WARN_FILE, () => 'w'], [ACTION_FILE, (e) => e.action], [NOTE_FILE, () => 'n']]) {
    for (const [key, list] of Object.entries(loadJson(file))) {
      if (!key.startsWith(`${guild.id}:`)) continue;
      for (const e of list) if (e.by === userId) { mine.push({ kind: kind(e), at: Date.parse(e.at) }); targets.add(key); }
    }
  }
  const n = (k) => { const all = mine.filter((e) => e.kind === k); return `${all.length} (${all.filter((e) => e.at >= since).length} in 30d)`; };
  const last = Math.max(...mine.map((e) => e.at).filter(Number.isFinite));
  const hm = (ms) => { const m = Math.round(ms / 60e3); return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h ${m % 60}m`; }, { active, online, hours } = modTime(guild.id, userId);
  const times = (s) => `${hm(s.today)} today · ${hm(s.week)} in 7d · ${hm(s.month)} in 30d · ${hm(s.all)} in 90d`;
  return new EmbedBuilder().setTitle('🛡️ Moderation stats').addFields(
    ...[['Warnings given', 'w'], ['Timeouts', 't'], ['Kicks', 'k'], ['Bans', 'b'], ['Unbans', 'ub'], ['Roles given', 'ra'], ['Roles taken', 'rr'], ['Notes written', 'n']].map(([name, k]) => ({ name, value: n(k), inline: true })),
    { name: 'Members moderated', value: String(targets.size), inline: true },
    { name: 'Total actions', value: `${mine.length} (${mine.filter((e) => e.at >= since).length} in 30d)`, inline: true },
    { name: 'Last action', value: Number.isFinite(last) ? `<t:${Math.floor(last / 1000)}:R>` : 'Never', inline: true },
    { name: 'Active in chat', value: times(active), inline: false },
    { name: 'Online', value: times(online), inline: false },
    { name: 'Active while online (30d)', value: online.month ? `${Math.min(100, Math.round((100 * active.month) / online.month))}%` : 'Not tracked yet', inline: true },
    { name: 'Usually online', value: usualHours(hours), inline: true },
  ).setFooter({ text: 'Commands, aliases and actions in Fluxer itself (while Onyx is online); AutoMod counts as Onyx. Active in chat: messages and moderation actions, each counting as 5 minutes, overlaps merged. Online: checked every 5 minutes; usually online = hours they were online at least half the time in the last 30 days, in your time zone.' }).toJSON();
}
/** The hours (UTC, from modTime) someone is online at least half the time, as ranges in the reader's time zone. */
export function usualHours(hours) {
  if (hours.every((s) => s == null)) return 'Not tracked yet';
  const on = hours.map((s) => s >= 0.5), now = new Date();
  if (on.every(Boolean)) return 'Around the clock';
  const ts = (h) => `<t:${Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), h) / 1000}:t>`, out = [];
  for (let h = 0; h < 24; h++) {
    if (!on[h] || on[(h + 23) % 24]) continue; // not the start of a range
    let e = h;
    while (on[(e + 1) % 24]) e = (e + 1) % 24;
    out.push(`${ts(h)}–${ts((e + 1) % 24)}`);
  }
  return out.join(', ') || 'Under half the time at any hour';
}
/** userCard for whoever `userId` is: the member, else the user (fetched), else just the ID. */
async function cardFor(guild, userId) {
  const member = await guild.members.resolve(userId).catch(() => null);
  return userCard(guild, userId, member, member?.user ?? (await guild.client?.users?.fetch(userId).catch(() => null)));
}

/** %l: a user's warnings and notes in `guild`, newest last, trimmed to fit one message. */
export function historyText(guild, userId) {
  const key = `${guild.id}:${userId}`;
  const when = (at) => `<t:${Math.floor(Date.parse(at) / 1000)}:d>`;
  const warns = loadWarns()[key] ?? [], notes = loadJson(NOTE_FILE)[key] ?? [], actions = loadJson(ACTION_FILE)[key] ?? [];
  const head = `📋 **<@${userId}>** in **${guild.name}**: ${warns.length} warning(s), ${actions.length} other action(s), ${notes.length} note(s)`;
  const sec = (title, list, fmt) => (list.length ? [`**${title}**`, ...list.map(fmt)] : []);
  const did = { t: (a) => `🔇 timed out for ${a.dur}`, k: () => '👢 kicked', b: (a) => `🔨 banned${a.dur ? ` for ${a.dur}` : ''}`, ub: () => '✅ unbanned', ut: () => '🔊 timeout removed', ra: (a) => `➕ given ${a.roles.map((r) => `<@&${r}>`).join(', ')}`, rr: (a) => `➖ lost ${a.roles.map((r) => `<@&${r}>`).join(', ')}` };
  const by = (e) => (e.via ? `**${e.via}**` : `<@${e.by}>`); // automatic: what did it, not @Onyx
  let lines = [
    ...sec('Warnings', warns, (w, i) => `${i + 1}. ${when(w.at)} by ${by(w)}: ${w.reason}`),
    ...sec('Timeouts, kicks, bans and roles', actions, (a) => `• ${when(a.at)} ${did[a.action]?.(a) ?? a.action} by ${by(a)}${a.reason ? `: ${a.reason}` : ''}`),
    ...sec('Notes', notes, (n, i) => `${i + 1}. ${when(n.at)} by <@${n.by}>: ${n.text}`), // numbered for %dn
  ];
  const m = userMessages(guild.id, userId); // last: trimming drops the oldest warnings and actions first
  if (m.since) lines.push('**Messages sent**', `• ${m.today} today · ${m.week} in the last 7 days · ${m.month} in the last 30 days · ${m.all} in total (counted since ${when(`${m.since}T00:00:00Z`)})`);
  // Over the limit: drop the oldest entries first (keep section headers).
  while (lines.length && [head, ...lines].join('\n').length > 1950) {
    const i = lines.findIndex((l) => !l.startsWith('**') && !l.startsWith('… '));
    if (i < 0) break;
    lines.splice(i, 1);
    if (!lines[0]?.startsWith('… ')) lines.unshift('… (older entries hidden; see the web UI)');
  }
  return [head, ...lines].join('\n').slice(0, 2000);
}

// What can follow a command name without a space (see handle): a user, and for purge a count / #channel / all.
const isUser = (x) => Boolean(parseUserMention(x));
/** The users at the start of `args`. */
const leadUsers = (args) => { const n = args.findIndex((x) => !isUser(x)); return n < 0 ? args : args.slice(0, n); };
const isPurgeArg = (x) => isUser(x) || /^<#\d+>$/.test(x) || x === 'all';
const GLUED = Object.fromEntries([
  ...['l', 'n', 'w', 't', 'k', 'b', 'ub', 'dw', 'dn', 'u', 'r', 'ra', 'rr', 'rn', 'rnd', 'to'].map((c) => [c, isUser]),
  ['p', (x) => /^\d{1,4}$/.test(x) || isPurgeArg(x)], ['p!', isPurgeArg],
  ...['s', 's!'].map((c) => [c, (x) => parseSlow(x) !== null || /^<#\d+>$/.test(x)]), // %s10s, %s<#channel>
]);

/** A name without case, spacing or decoration: "! Hexl" and "𝐇𝐞𝐱𝐥" are both "hexl". */
export const looseName = (n) => String(n ?? '').normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
/**
 * Members called `name`: username#discriminator, or (any case) a username, display name or community nickname.
 * Exact names win; if none, names that match once decoration is ignored ("hexl" finds "! Hexl"). Search hits.
 */
export async function findMembers(guild, name) {
  const [, user, disc] = name.match(/^(.+)#(\d{4})$/) ?? [null, name];
  const q = user.toLowerCase(), lq = looseName(user), exact = new Map(), loose = new Map();
  const names = (h) => [h.username, h.globalName, h.nickname];
  const check = (h) => {
    if (disc) { if (h.username.toLowerCase() === q && h.discriminator === disc) exact.set(h.userId, h); return; }
    if (names(h).some((n) => n?.toLowerCase() === q)) exact.set(h.userId, h);
    else if (lq && names(h).some((n) => looseName(n) === lq)) loose.set(h.userId, h);
  };
  // Search matches parts of names ("onyx" finds "LenokAcinonyx"), so page through and keep exact matches.
  for (const query of lq && lq !== q ? [user, lq] : [user]) { // the loose form too: "!hexl" should find "! Hexl"
    for (let offset = 0; offset < 1000; offset += 100) { // shortcut: first 1000 hits; a name shared more widely needs #discriminator or an ID
      const page = await guild.members.search({ query, limit: 100, offset });
      page.members.forEach(check);
      if (!page.hasMore || !page.members.length) break;
    }
  }
  // Cached members too: a nickname set moments ago may not be in the search index yet.
  for (const m of guild.members.values?.() ?? []) {
    if (m.user) check({ userId: m.user.id, username: m.user.username, discriminator: m.user.discriminator, globalName: m.user.globalName, nickname: m.nick, member: m });
  }
  return [...(exact.size ? exact : loose).values()];
}
export const NUMBERS = ['1️⃣', '2️⃣', '3️⃣', '4️⃣', '5️⃣', '6️⃣', '7️⃣', '8️⃣', '9️⃣', '🔟'];
export const PICK = { ms: 60e3 }; // how long the list waits for a pick (an object so the smoke test can shorten it)
/** The list's embeds: up to 5 members one embed each (display name and picture as the author, username in the footer), more in one embed of inline fields. */
async function pickEmbeds(guild, list, nums) {
  const shown = (h) => h.globalName || h.username, tag = (h) => userTag(h);
  if (list.length > 5) {
    return [new EmbedBuilder().setTitle('Pick a member').addFields(...list.map((h, i) => ({ name: `${nums[i]} ${shown(h)}`, value: `${tag(h)}${h.nickname ? `\nNickname: ${h.nickname}` : ''}`, inline: true }))).toJSON()];
  }
  return Promise.all(list.map(async (h, i) => {
    const m = h.member ?? (await guild.members.resolve(h.userId).catch(() => null));
    const e = new EmbedBuilder().setTitle(nums[i]).setAuthor({ name: shown(h), ...(m?.displayAvatarURL && { iconURL: m.displayAvatarURL() }) }).setFooter({ text: tag(h) });
    if (h.nickname) e.setDescription(`Nickname: ${h.nickname}`); // a match by nickname shows why
    return e.toJSON();
  }));
}
/**
 * Several members share a name: post them numbered, wait for the command's author to react with a number or reply to
 * the list with one, then delete the list (and the reply). Returns the user ID, or null if nobody was picked in time.
 */
async function pickMember(message, name, hits) {
  const list = hits.slice(0, NUMBERS.length), nums = NUMBERS.slice(0, list.length), client = message.client;
  const content = `⚠️ ${hits.length} members are called **${name}**${hits.length > list.length ? ` (first ${list.length} shown; use username#1234 or an ID for the others)` : ''}. React with the number of the one you mean, or reply to this message with it.`;
  // Straight to the channel: a silent command (-s) still has to ask. Mentions nobody.
  const prompt = await client.channels.send(message.channelId, { content, embeds: await pickEmbeds(message.guild, list, nums), allowedMentions: { parse: [] } });
  let pick;
  const picked = new Promise((resolve) => (pick = resolve));
  const by = message.author.id;
  const onReact = (p) => { if (p.messageId === prompt.id && p.userId === by && nums.includes(p.emoji?.name)) pick(nums.indexOf(p.emoji.name)); };
  const onMessage = (m) => {
    const n = Number(m.content?.trim());
    if (m.channelId !== message.channelId || m.author?.id !== by || m.messageReference?.messageId !== prompt.id || !(Number.isInteger(n) && n >= 1 && n <= list.length)) return;
    m.delete().catch(() => {});
    pick(n - 1);
  };
  client.on(Events.MessageReactionAdd, onReact);
  client.on(Events.MessageCreate, onMessage);
  const timer = setTimeout(() => pick(-1), PICK.ms);
  (async () => { for (const n of nums) await prompt.react(n).catch(() => {}); })(); // listening already: a quick pick needn't wait
  try {
    const i = await picked;
    return i >= 0 ? list[i].userId : null;
  } finally {
    clearTimeout(timer);
    client.off(Events.MessageReactionAdd, onReact);
    client.off(Events.MessageCreate, onMessage);
    await prompt.delete().catch(() => {});
  }
}
// Commands whose first argument is a member, so it may be a name instead (%r: role names). Banned users are found too (findBanned).
const NAMED = new Set(['l', 'n', 'dn', 'w', 't', 'k', 'b', 'ub', 'dw', 'u', 'ra', 'rr', 'rn', 'rnd', 'a']);
/** Banned users called `name` (username#1234, or any case a username or display name), as findMembers returns them. */
export async function findBanned(guild, name) {
  const [, user, disc] = name.match(/^(.+)#(\d{4})$/) ?? [null, name];
  const q = user.toLowerCase(), lq = looseName(user);
  const hits = (await guild.fetchBans()).map((b) => ({ userId: b.user.id, username: b.user.username, discriminator: b.user.discriminator, globalName: b.user.globalName }));
  const exact = hits.filter((h) => (disc ? h.username?.toLowerCase() === q && h.discriminator === disc : [h.username, h.globalName].some((n) => n?.toLowerCase() === q)));
  return exact.length || disc ? exact : hits.filter((h) => lq && [h.username, h.globalName].some((n) => looseName(n) === lq));
}
/** args[i] (or a "quoted name" from it) is a name, not a user: swap in the member's ID. Returns an error text, or null. */
async function resolveName(message, args, i) {
  let j = i;
  if (args[i].startsWith('"')) while (j < args.length - 1 && !(args[j].endsWith('"') && (j > i || args[i].length > 1))) j++;
  const name = args.slice(i, j + 1).join(' ').replace(/^"|"$/g, '');
  if (!name) return null;
  let hits = await findMembers(message.guild, name).catch(() => null);
  if (!hits) return `❌ Couldn't search the members for **${name}**. Use an @mention or a user ID.`;
  if (!hits.length) hits = await findBanned(message.guild, name).catch(() => []); // %u / %ub / %l on someone banned
  if (!hits.length) return `❌ No member or banned user is called **${name}**. Use their username (username#1234 if several share it), display name, nickname, an @mention or a user ID.`;
  const id = hits.length === 1 ? hits[0].userId : await pickMember(message, name, hits);
  if (!id) return `❌ Nobody picked from the list for **${name}**, so nothing was done.`;
  args.splice(i, j - i + 1, id);
  return null;
}

/**
 * With a reply, args[i] that is exactly one member's username (or username#1234) is the target instead of the replied-to
 * author. Anything else (no such username, or several sharing it) stays part of the reason: "%w links" by reply still warns.
 */
async function usernameOverride(message, args, i, needDisc = false) {
  const w = args[i];
  if (!w || w.startsWith('"')) return false;
  const [, user, disc] = w.match(/^(.+)#(\d{4})$/) ?? [null, w];
  if (needDisc && !disc) return false; // with a reply, a bare word ("%b sure, evader") is the reason, not a member called "sure"
  const hits = (await findMembers(message.guild, w).catch(() => [])).filter((h) => h.username?.toLowerCase() === user.toLowerCase() && (!disc || h.discriminator === disc));
  if (hits.length !== 1) return false;
  args[i] = hits[0].userId;
  return true;
}

// Forwards: Fluxer sends a forward's comment as a separate message right after it, so "channel:author" -> the forwarded
// message ({ channelId, messageId, at, by: the command message that used it }) selects the user for their next command.
const forwards = new Map();
const FORWARD_MS = 120e3; // shortcut: in memory and per channel; long enough to type the command by hand after forwarding
const isForward = (m) => m?.messageReference?.type === 1;

/** May `member` use the bot's commands: the owner, else anyone with a role, or only these roles if `botRoles` (Settings › General) lists some. */
export function canUse(guild, member, { botRoles } = {}) {
  if (!member) return false;
  if (guild.ownerId === member.id) return true;
  const only = String(botRoles ?? '').match(/\d{15,}/g);
  return member.roles.roleIds.some((id) => id !== guild.id && (!only || only.includes(id)));
}

export async function handle(message, PREFIX, opts = {}) {
  if (message.author.bot || !message.guild) return;
  if (await runAutomod(message, opts)) return; // blocked: not run as a command either
  if (await checkPastes(message, opts).catch((e) => (console.error(e), false))) return; // its linked pastes, the same way
  await noteTicketReply(message).catch((e) => console.error(e)); // before commands: %pin's rename must come after this one
  if (isForward(message)) {
    const now = Date.now();
    for (const [k, f] of forwards) if (now - f.at > FORWARD_MS) forwards.delete(k);
    forwards.set(`${message.channelId}:${message.author.id}`, { ...message.messageReference, at: now });
  }
  checkRepos(message, opts).catch((e) => console.error(e)); // in the background: a scan takes seconds
  if (!message.content.startsWith(PREFIX)) return;
  // 👀 while it runs, taken off after unless the command deleted its message. Not for members with no role: they're ignored.
  const m = message.member, seen = canUse(message.guild, m, opts);
  const eyes = seen && message.react?.('👀').then(() => true, () => false);
  const del = message.delete;
  let deleted = false; // a deleted message takes its reactions with it: no call needed
  message.delete = (...a) => ((deleted = true), del.apply(message, a));
  try {
    const parts = splitChain(message.content, PREFIX);
    if (parts.length > 1) return await runChain(message, parts, PREFIX, opts);
    return await command(message, PREFIX, opts);
  } finally {
    message.delete = del;
    if ((await eyes) && !deleted) message.removeReaction('👀').catch(() => {});
  }
}

const SILENT = /\s(-s|--silent)(?=\s|$)/i, SILENT_ALL = /\s+(-s|--silent)(?=\s|$)/gi;
const TO_DM = /\s(-dm|--dm)(?=\s|$)/i, TO_DM_ALL = /\s+(-dm|--dm)(?=\s|$)/gi;
const CHAIN_MAX = 10;
/**
 * "%w x spam; %k x" -> ['%w x spam', ';', '%k x']. A separator (; & && ||) only counts right before the prefix,
 * so reasons like "Tom & Jerry" stay whole.
 */
export function splitChain(content, PREFIX) {
  const p = PREFIX.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return content.split(new RegExp(`\\s*(&&|\\|\\||;|&)\\s*(?=${p})`)).slice(0, CHAIN_MAX * 2 - 1);
}

// A reply/post that means the command didn't work (also "`user`: ❌ ..." from a several-users command).
const isError = (t) => /(^|: )(❌|⚠️(?! Warned)|Usage)/.test(typeof t === 'string' ? t : t?.content ?? '');

/**
 * Run a chain: ; and & run the next command anyway, && only if the previous worked, || only if it failed.
 * "Worked" = it posted something that isn't an error (a command that silently does nothing, e.g. no permission, failed).
 * Replies go into the channel, naming the command: the first success deletes the message they would reply to.
 */
async function runChain(message, parts, PREFIX, opts) {
  const { content, reply, send } = message;
  let ok = true;
  try {
    for (let i = 0; i < parts.length; i += 2) {
      const op = parts[i - 1];
      if ((op === '&&' && !ok) || (op === '||' && ok)) continue;
      let worked = null; // null: nothing posted
      const note = (t) => { worked = worked !== false && !isError(t); };
      message.content = parts[i];
      message.chainNote = note;
      message.send = (t) => (note(t), send.call(message, t));
      message.reply = (t) => (note(t), send.call(message, `\`${parts[i].slice(0, 50)}\`: ${t}`));
      await command(message, PREFIX, opts).catch((e) => { worked = false; console.error(e); });
      ok = worked === true;
    }
  } finally {
    Object.assign(message, { content, reply, send });
    delete message.chainNote;
  }
}

/** One command message (no chain). */
async function command(message, PREFIX, opts) {
  // -s / --silent anywhere after the command: run it without posting, replying or DMing anything (errors included).
  if (SILENT.test(message.content)) {
    const { content, send, reply } = message;
    message.content = content.replace(SILENT_ALL, '');
    message.send = message.reply = (t) => (message.chainNote?.(t), Promise.resolve(null)); // a chain still sees if it worked
    try { return await command(message, PREFIX, { ...opts, silent: true }); } finally { Object.assign(message, { content, send, reply }); }
  }
  // -dm / --dm: what it would post or reply goes to the DMs of whoever typed it instead (e.g. %l in a ticket, out of the opener's sight).
  if (TO_DM.test(message.content)) {
    const { content, send, reply } = message;
    let warned = false;
    message.content = content.replace(TO_DM_ALL, '');
    message.send = message.reply = async (t) => {
      message.chainNote?.(t);
      return message.author.createDM().then((c) => c.send(t)).catch(() => { // DMs closed: say so once, without the output
        if (!warned) { warned = true; return send.call(message, `❌ <@${message.author.id}>, I couldn't DM you: allow DMs from this server's members and try again.`).catch(() => null); }
        return null;
      });
    };
    try { return await command(message, PREFIX, opts); } finally { Object.assign(message, { content, send, reply }); }
  }
  let [cmd, ...args] = message.content.slice(PREFIX.length).trim().split(/\s+/);
  let key = cmd?.toLowerCase() ?? '';
  if (key.startsWith(PREFIX.toLowerCase())) key = `a${key.slice(PREFIX.length)}`; // %%x = %ax, %% x = %a x
  if (Object.hasOwn(LONG_NAMES, key)) key = LONG_NAMES[key];
  // %ticket open = %to; %ticket close [completed|notplanned] = %tc / %tcc / %tcn.
  if (key === 'ticket' && /^(open|close)$/i.test(args[0] ?? '')) {
    const as = /^c/i.test(args[0]) && args[1]?.toLowerCase().match(/^(completed|notplanned|not-planned)$/)?.[1];
    key = /^o/i.test(args[0]) ? 'to' : as ? (as === 'completed' ? 'tcc' : 'tcn') : 'tc';
    args = args.slice(as ? 2 : 1);
  }
  // Shorthand: %as / %bx! = %a s / %b x! (short command + alias), unless the name is already a command.
  // The user may be glued on too: %as<id> = %a s <id>.
  if (!Object.hasOwn(COMMANDS, key) && !BUILTIN.includes(key) && !Object.hasOwn(customCommands(message.guild.id), key) && !Object.hasOwn(customScripts(message.guild.id), key)) {
    const aliases = parseActionAliases(opts.actionAliases).aliases;
    const names = [...aliases.keys()].sort((x, y) => y.length - x.length); // longest first: p! before p
    let short, alias, user;
    for (const c of ['ub', 'a', 'w', 't', 'm', 'k', 'b']) {
      if (!key.startsWith(c)) continue;
      const rest = key.slice(c.length);
      alias = names.find((n) => rest === n || (rest.startsWith(n) && isUser(rest.slice(n.length))));
      if (alias) { short = c; user = rest.slice(alias.length); break; }
    }
    if (short) {
      if (short !== 'a') opts = { ...opts, shortAlias: alias }; // %wx note: alias x as the reason, plus the note (like %ax)
      key = LONG_NAMES[short] ?? short;
      if (user) args = [user, ...args];
      const lead = leadUsers(args);
      args = [...lead, alias, ...args.slice(lead.length)]; // alias goes where the reason does
    } else {
      // Argument without a space: %p50, %k<@id>. Only when the rest is a valid argument, so %hello isn't %h + ello.
      const glued = Object.keys({ ...COMMANDS, ...LONG_NAMES, to: 1 }).sort((x, y) => y.length - x.length)
        .find((n) => key.startsWith(n) && GLUED[LONG_NAMES[n] ?? n]?.(key.slice(n.length)));
      if (glued) {
        args = [key.slice(glued.length), ...args];
        key = LONG_NAMES[glued] ?? glued;
      }
    }
  }
  // %r a / %role add = %ra, %r r / %role remove = %rr; the user may be glued on: %r a<id>.
  const sub = key === 'r' && args[0]?.toLowerCase().match(/^(add|a|remove|r)(.*)$/);
  if (sub && (!sub[2] || isUser(sub[2]))) {
    key = sub[1].startsWith('a') ? 'ra' : 'rr';
    args = [...(sub[2] ? [sub[2]] : []), ...args.slice(1)];
  }
  // %mal whitelist / blacklist [repo or sha256] = %malw / %malb.
  if (key === 'mal' && /^(white|black)list$/i.test(args[0] ?? '')) [key, args] = [/^w/i.test(args[0]) ? 'malw' : 'malb', args.slice(1)];
  // Several users: %a <user> <user> h, %a h <user> <user>, %k <user> <user> reason: the command runs once for each.
  if (['a', 'l', 'n', 'w', 't', 'k', 'b', 'ub', 'dw', 'dn', 'r', 'ra', 'rr', 'rn'].includes(key)) {
    const at = key === 'a' && !isUser(args[0] ?? '') ? 1 : 0;
    const users = leadUsers(args.slice(at));
    if (users.length > 1) {
      const rest = [...args.slice(0, at), ...args.slice(at + users.length)];
      // The first success deletes the command, so later errors can't be replies: post them, naming the user.
      const reply = message.reply;
      for (const u of new Set(users.map(parseUserMention))) {
        message.reply = (t) => message.send(`\`${u}\`: ${t}`);
        await act(message, key, [u, ...rest], PREFIX, opts).catch((e) => console.error(e));
      }
      message.reply = reply;
      return;
    }
  }
  return act(message, key, args, PREFIX, opts);
}

/** The owner, or a member with Administrator or ModerateMembers: who gets moderation stats and active time. */
const isStaff = (guild, id, member) => guild.ownerId === id || ['Administrator', 'ModerateMembers'].some((p) => member?.permissions?.has(PermissionFlags[p]));

/** What %l posts about a user (also what a reply to it re-renders). */
async function logPayload(guild, targetId) {
  const who = await guild.members.resolve(targetId).catch(() => null);
  const staff = isStaff(guild, targetId, who);
  return { content: historyText(guild, targetId), embeds: [await cardFor(guild, targetId), ...(staff ? [modStatsCard(guild, targetId)] : [])], allowedMentions: { parse: [] } };
}

/** One command, after handle() has worked out which (`key`) and its arguments. */
async function act(message, key, args, PREFIX, opts) {
  const guild = message.guild;
  const mod = message.member ?? (await guild.members.resolve(message.author.id));
  // Members who can't use the bot (no role, or none of Settings › General's `botRoles`) get nothing, not even help/custom
  // commands, except closing their own ticket (opened from a panel). The owner always counts.
  if (!canUse(guild, mod, opts) && !(['tc', 'tcc', 'tcn'].includes(key) && isTicketOwner(message.channelId, mod.id))) return;
  if (key === 'help') return message.reply(helpText(PREFIX, guild.id));
  if (key === 'report') { // for any member who can use the bot; quiet, so the reported member doesn't see it: the answer goes by DM
    const ref = message.messageReference;
    const reported = message.referencedMessage?.author ? message.referencedMessage : ref ? await message.client.channels.fetchMessage(ref.channelId, ref.messageId).catch(() => null) : null;
    const r = reportCommand(message, reported, args, PREFIX);
    record(guild.id, mod.id, { action: 'report', msg: message.id }); // marker only: an edit doesn't report again
    await message.delete().catch(() => {});
    message.chainNote?.(r.error ?? r.text);
    if (!opts.silent) await message.author.createDM().then((c) => c.send(r.error ?? r.text)).catch(() => {});
    return;
  }
  if (['tc', 'tcc', 'tcn', 'pin'].includes(key)) return ticketCommand(key, message, args, mod, PREFIX, opts);
  if (key === 'to' && !opts.silent && !opts.toDm) { // nothing in the channel it's typed in; only errors go to the mod's DMs (closed DMs: dropped)
    const { reply, send } = message;
    message.send = message.reply = (t) => (message.chainNote?.(t), /^❌/.test(t) ? message.author.createDM().then((c) => c.send(t)).catch(() => null) : Promise.resolve(null));
    try { return await act(message, key, args, PREFIX, { ...opts, toDm: true }); } finally { Object.assign(message, { reply, send }); }
  }
  if (key === 'to') { // members use the ticket panel; %to is only for staff
    if (!mod.permissions.has(PermissionFlags.ModerateMembers)) return message.delete().catch(() => {});
    try { // quiet: the command message goes too, opened or not (errors went to DMs)
      // %to <user> [subject], or as a reply: a ticket with that member instead of for the mod. A username only if it's
      // exactly one member's, so "%to help" stays a subject.
      let id = parseUserMention(args[0] ?? '') || ((await usernameOverride(message, args, 0, !!(message.referencedMessage || message.messageReference))) && args[0]);
      if (id) args = args.slice(1);
      else if (message.referencedMessage || message.messageReference) {
        const r = message.referencedMessage ?? (await message.client.channels.fetchMessage(message.messageReference.channelId, message.messageReference.messageId).catch(() => null));
        if (r?.author?.bot) return await message.reply("❌ Bots can't have tickets.");
        id = r?.author?.id;
      }
      let user = null;
      if (id && id !== mod.id) { // yourself: the usual ticket
        user = (await guild.members.resolve(id).catch(() => null))?.user;
        if (!user) return await message.reply('❌ That user is not in this server.');
        if (user.bot) return await message.reply("❌ Bots can't have tickets.");
      }
      return await ticketCommand('ticket', message, args, mod, PREFIX, opts, user);
    } finally { await message.delete().catch(() => {}); }
  }
  let replied = null;
  // A typed user wins: the replied-to (or forwarded) message is ignored, so it's neither the target nor deleted.
  const typedUser = key === 'p' || key === 'p!' ? args.some((a) => parseUserMention(a)) : parseUserMention(args[0] ?? '') || (key === 'a' && parseUserMention(args[1] ?? ''));
  if (!typedUser && (key === 'a' || Object.hasOwn(COMMANDS, key))) {
    const fetchRef = ({ channelId, messageId }) => message.client.channels.fetchMessage(channelId, messageId).catch(() => null);
    replied = message.referencedMessage;
    if (!replied?.author && message.messageReference) replied = await fetchRef(message.messageReference);
    if (isForward(replied)) replied = await fetchRef(replied.messageReference); // a reply to a forward: its original
    // No reply: the message this mod just forwarded here, once (every command of one chain shares it).
    const f = !message.messageReference && forwards.get(`${message.channelId}:${message.author.id}`);
    if (f && Date.now() - f.at <= FORWARD_MS && (f.by ?? message.id) === message.id) {
      f.by = message.id;
      replied = await fetchRef(f);
    }
  }
  // A reply to the bot's %l output: about the user it shows, and that log stays (it isn't their message to delete).
  const logged = replied?.author?.id === message.client.user?.id && replied.content?.match(/^📋 \*\*<@(\d+)>\*\* in /);
  // Then edit that log to show the action applied (re-rendered; a failed command leaves it as it was).
  if (logged && !opts.fromLog) {
    const log = replied;
    try { return await act(message, key, args, PREFIX, { ...opts, fromLog: true }); } finally { if (log.edit) await log.edit(await logPayload(guild, logged[1])).catch(() => {}); }
  }
  // A reply to an alert (AutoMod, Malguard, anti-nuke, staff left, notifications and reports): about the member it names, and the alert stays. %u keeps its own handling.
  const alerted = !logged && key !== 'u' && replied?.author?.id === message.client.user?.id
    && replied.content?.match(/^(?:<@&\d+> )?(?:🛡️ AutoMod |🧪 \*\*Malguard|🚨 \*\*Anti-nuke|🚪 \*\*Staff left|🔔 \*\*)[^\n]*?<@(\d+)>/u);
  if (logged || alerted) replied = { author: { id: (logged || alerted)[1] }, delete: async () => {} };
  // In a ticket, no reply and no user typed: the command is about the ticket's opener (%ra verified, %w spam). Nothing to delete.
  const opener = !replied && !typedUser && !['p', 'p!'].includes(key) && (key === 'a' || Object.hasOwn(COMMANDS, key)) && ticketOwner(message.channelId);
  if (opener) replied = { author: { id: opener }, delete: async () => {} };
  // Only for those allowed to run it: others get the usual refusal, not a search or a list.
  if (NAMED.has(key) && args.length && (mod.permissions.has(PermissionFlags[COMMANDS[key].perm]) || ((key === 'ra' || key === 'rr') && grantable(guild, mod, opts.roleGrants).size))) {
    // %a takes the user and alias in either order: the name is whichever isn't an alias. A short form (%wx name) put its alias first.
    const i = (key === 'a' ? !parseUserMention(args[0]) && parseActionAliases(opts.actionAliases).aliases.has(args[0].toLowerCase()) : opts.shortAlias && args[0] === opts.shortAlias) ? 1 : 0;
    if (args[i] && !parseUserMention(args[i])) {
      if (replied) { if (await usernameOverride(message, args, i, true)) replied = null; } // a typed username#1234 wins over the reply
      else { const error = await resolveName(message, args, i); if (error) return message.reply(error); }
      if (!replied && i && key !== 'a') args.unshift(args.splice(1, 1)[0]); // the member first, then the alias as the reason
    }
  }
  // %rnd <user> [reason] = %rn <user> "{rand}" [reason] (after name lookup, so the user is a mention by now).
  if (key === 'rnd') { args.splice(isUser(args[0] ?? '') ? 1 : 0, 0, '"{rand}"'); key = 'rn'; }
  let esc = null; // escalation of the alias used, if it escalates
  const preset = key === 'a';
  if (preset) {
    // %a [<user>] <alias> [note] or %a <alias> <user> [note] -> the alias's command, e.g. "%t <user> 10m Spamming — note".
    const [target, alias, ...note] = parseUserMention(args[0] ?? '') ? args
      : parseUserMention(args[1] ?? '') ? [args[1], args[0], ...args.slice(2)] : [null, ...args];
    const a = parseActionAliases(opts.actionAliases).aliases.get(alias?.toLowerCase());
    if (!a) {
      if (!mod.permissions.has(PermissionFlags.ModerateMembers)) return message.delete().catch(() => {});
      const known = [...parseActionAliases(opts.actionAliases).aliases.keys()].map((k) => `\`${k}\``).join(', ');
      return message.reply(`Usage: \`${PREFIX}a <user> <alias> [note]\` or reply with \`${PREFIX}a <alias>\`. Aliases: ${known || 'none yet (set them in the web UI under Settings › Aliases)'}`);
    }
    const who = target ? parseUserMention(target) : replied?.author?.id;
    esc = who ? escalate(a, alias.toLowerCase(), guild.id, who) : null;
    const step = esc ?? a;
    key = step.action;
    const reason = esc ? `${a.reason} ${esc.tag}` : a.reason;
    args = [...(target ? [target] : []), ...(step.dur ? [step.dur] : []), ...(key === 'rn' ? `"${step.nick}"`.split(/\s+/) : []), ...reason.split(/\s+/), ...(note.length ? ['—', ...note] : [])];
  }
  if (!Object.hasOwn(COMMANDS, key)) { // hasOwn: not inherited names like %constructor
    const custom = customCommands(guild.id), scripts = customScripts(guild.id);
    if (Object.hasOwn(custom, key)) await message.send(custom[key]);
    else if (Object.hasOwn(scripts, key)) await scriptCommand(message, key, scripts[key], args, PREFIX, opts);
    else if (key && !opts.silent) await message.react?.('❓').catch(() => {}); // no such command ("%" alone has no name)
    return;
  }
  const command = COMMANDS[key];
  const perm = PermissionFlags[command.perm];
  const name = key;

  // Silently delete it, so non-mods can't make the bot spam replies (fails quietly without Manage Messages).
  // %ra / %rr also for members a role grant (Settings › Moderation) covers; roleCommand limits them to those roles.
  const viaGrant = (key === 'ra' || key === 'rr') && grantable(guild, mod, opts.roleGrants).size > 0;
  if (!mod.permissions.has(perm) && !viaGrant) return message.delete().catch(() => {});

  if (name === 's' || name === 's!') {
    const all = name === 's' && args[0]?.toLowerCase() === 'all'; // %slowmode all = %s!
    const r = await slowmodeCommand(message, all ? 's!' : name, all ? args.slice(1) : args, PREFIX);
    if (r.error) return message.reply(r.error);
    if (r.changes.length) record(guild.id, mod.id, { action: all ? 's!' : name, msg: message.id, changes: r.changes });
    await message.delete().catch(() => {});
    return message.send(r.text);
  }
  if (name === 'pause' || name === 'pause!') {
    if (name === 'pause!' && args[0]?.toLowerCase() !== 'confirm') return message.reply(`⚠️ This pauses (or unpauses) every channel normal members can see. Run \`${PREFIX}pause! confirm\` to go ahead.`);
    const length = args[name === 'pause' ? 0 : 1], ms = timerMs(length);
    if (length && !ms) return message.reply(`Usage: \`${PREFIX}${command.usage}\` (a year at most).`);
    const paused = () => (name === 'pause' ? isPaused(message.channelId) : isPaused(null, guild.id)), at = Date.now() + ms;
    const later = () => addTimer({ type: 'pause', guild: guild.id, at, name, channel: message.channelId });
    if (ms && paused()) { // already paused: only set when it ends
      cancelUnpause(guild.id, name, message.channelId);
      later();
      await message.delete().catch(() => {});
      return message.send(`⏸️ Already paused; it now unpauses by itself ${stamp(at)}.`);
    }
    const r = await pauseCommand(message, name, opts);
    if (r.error) return message.reply(r.error);
    cancelUnpause(guild.id, name, message.channelId);
    if (ms && paused()) { later(); r.text += ` It unpauses by itself ${stamp(at)}.`; }
    record(guild.id, mod.id, { action: name, msg: message.id, channel: message.channelId, paused: name === 'pause' ? isPaused(message.channelId) : isPaused(null, guild.id) });
    await message.delete().catch(() => {});
    return message.send(r.text);
  }
  if (name === 'malw' || name === 'malb') {
    const r = malListCommand(name === 'malw' ? 'whitelist' : 'blacklist', args, guild.id, PREFIX);
    return r.error ? message.reply(r.error) : message.send({ content: r.text, allowedMentions: { parse: [] } });
  }
  if (name === 'mal') {
    // One message: "Scanning…", edited into the result once the scan is done.
    const status = await message.send('🔎 Scanning, this can take a few minutes…').catch(() => null);
    // No pings: the text has the repo's description, which its (possibly malicious) owner wrote.
    const files = [message, replied].flatMap((m) => [...(m?.attachments?.values?.() ?? [])]);
    const r = await malCommand(args, opts, PREFIX, guild.id, files), t = r.error ?? r.text, out = { content: t, allowedMentions: { parse: [] } };
    if (status?.edit && (await status.edit(out).then(() => true, () => false))) return message.chainNote?.(t); // so scripts/chains see the result
    return r.error ? message.reply(t) : message.send(out);
  }
  // %u replying to an anti-nuke alert: give the roles back, as %ra would (so within the mod's own role height).
  const alert = name === 'u' && !args.length && replied?.author?.id === message.client.user?.id && parseAlert(replied.content);
  if (alert) {
    if (alert.userId === mod.id) return message.reply("❌ You can't give your own roles back: ask another mod.");
    const r = await roleCommand(message, 'ra', [`<@${alert.userId}>`, alert.roles.join(' ')], null, mod, PREFIX, opts).catch((e) => ({ error: `❌ Failed: ${e.message}` }));
    if (r.error) return message.reply(r.error);
    record(guild.id, mod.id, { ...r.rec, msg: message.id });
    await message.send({ content: r.text, allowedMentions: { parse: [] } });
    return message.delete().catch(() => {});
  }
  if (name === 'u') {
    // A reply to a %l log: about the user it shows.
    const typed = args[0] && isUser(args[0]) ? parseUserMention(args[0]) : null;
    const nums = args.slice(typed ? 1 : 0).join(' ').split(/[\s,]+/).filter(Boolean);
    const who = typed ?? replied?.author?.id; // numbers also work as a reply, or in a ticket (its opener)
    const r = await (who && /^#?\d/.test(nums[0] ?? '') ? undoWarnings(message, mod, opts, who, nums) : undoCommand(message, mod, opts, typed ?? logged?.[1])).catch((e) => ({ error: `❌ Undo failed: ${e.message}` }));
    if (r.error) return message.reply(r.error);
    record(guild.id, mod.id, { action: name, msg: message.id }); // marker only: an edit mustn't undo something else again
    await message.delete().catch(() => {});
    return message.send(r.text);
  }
  if (name === 'remind') {
    const r = remindCommand(guild.id, message.channelId, mod.id, args, PREFIX);
    if (r.error) return message.reply(r.error);
    record(guild.id, mod.id, { action: name, msg: message.id }); // marker only: an edit doesn't add a second one
    await message.send({ content: r.text, allowedMentions: { parse: [] } });
    return message.delete().catch(() => {});
  }
  if (name === 'members') {
    const r = await membersCommand(guild, args.join(' '), PREFIX).catch((e) => ({ error: `❌ Failed: ${e.message}` }));
    if (r.error) return message.reply(r.error);
    await message.send({ content: r.text, allowedMentions: { parse: [] } });
    return message.delete().catch(() => {});
  }
  if (name === 'r' || name === 'ra' || name === 'rr') {
    const r = await roleCommand(message, name, args, replied, mod, PREFIX, opts).catch((e) => ({ error: `❌ Failed: ${e.message}` }));
    if (r.error) return message.reply(r.error);
    if (r.rec) record(guild.id, mod.id, { ...r.rec, msg: message.id });
    await message.send(r.member ? { content: r.text, embeds: [userCard(guild, r.member.id, r.member)], allowedMentions: { parse: [] } } : r.text);
    return message.delete().catch(() => {});
  }
  if (name === 'p' || name === 'p!') {
    const r = await purgeCommand(message, name, args, replied, PREFIX, opts);
    if (r.error) return message.reply(r.error);
    record(guild.id, mod.id, { action: name, msg: message.id });
    await message.delete().catch(() => {});
    const note = await message.send({ content: r.text, allowedMentions: { parse: [] } }).catch(() => null); // it quotes the mod's "some text" filter: no pings
    if (note) setTimeout(() => note.delete?.().catch(() => {}), 5000).unref(); // don't leave clutter in a just-cleaned channel
    return;
  }

  const parsed = parseArgs(args, replied?.author?.id, name === 't' || name === 'b');
  const { targetId, duration: given, reason: typed } = parsed;
  // No duration given: the default from Settings (validated on save), else 10m.
  // An alias as the whole reason (%k @user s): its reason, and for %t its duration unless one was typed.
  // The command's own action wins over the alias's.
  // The alias name as the whole reason (%w @user x), or from a short form, where a note may follow (%wx bowser gif).
  let aliasName = typed.toLowerCase(), note = '';
  if (opts.shortAlias && aliasName.startsWith(`${opts.shortAlias} `)) [aliasName, note] = [opts.shortAlias, typed.slice(opts.shortAlias.length).trim()];
  const alias = preset || ['n', 'l', 'dw', 'dn', 'rn'].includes(name) ? null : parseActionAliases(opts.actionAliases).aliases.get(aliasName);
  // Used as a reason, an escalating alias still counts as a violation (the command's action still wins).
  if (alias && targetId) esc = escalate(alias, aliasName, guild.id, targetId);
  const reason = alias ? (esc ? `${alias.reason} ${esc.tag}` : alias.reason) + (note ? ` — ${note}` : '') : typed;
  const durText = given ? args.find(parseDuration) : name === 'b' ? (esc ?? alias)?.action === 'b' ? (esc ?? alias).dur : null : (alias?.action === 't' ? alias.dur : null) ?? (parseDuration(opts.defaultTimeout) ? opts.defaultTimeout : '10m');
  const duration = given ?? parseDuration(durText);
  const usage = PREFIX + (preset ? COMMANDS.a.usage : command.usage);
  if (!targetId) return message.reply(`Usage: \`${usage}\`, or reply to (or forward) a message with \`${usage.replace(' <user>', '')}\``);
  if (name === 'l') {
    await message.send(await logPayload(guild, targetId));
    return message.delete().catch(() => {});
  }
  if (name === 'b' && durText && !isBanLength(durText)) return message.reply('❌ A temporary ban can last from 1m to 730d. Leave the length out for a permanent ban.');
  if (targetId === message.author.id) return message.reply("❌ You can't moderate yourself.");
  if (targetId === message.client.user?.id) return message.reply('❌ Nice try.');

  // Target may not be in the guild (allowed for ban/unban only).
  const target = await guild.members.resolve(targetId).catch(() => null);
  if (target && name === 'ub') return message.reply('❌ That user is in this server, so not banned.');
  if (!target && !['b', 'ub', 'n', 'dw', 'dn'].includes(name)) return message.reply('❌ That user is not in this server.');
  if (target) {
    if (topRole(target) >= topRole(mod)) return message.reply('❌ That user is equal to or above you.');
    await guild.members.fetchMe();
    const able = { n: true, w: true, dw: true, dn: true, t: target.moderatable, k: target.kickable, b: target.bannable, rn: target._moderatableWith?.(PermissionFlags.ManageNicknames) }[name];
    if (!able) return message.reply("❌ I can't do that to this user (check my permissions/role position).");
    if (name === 't' && target.permissions?.has(PermissionFlags.Administrator)) return message.reply("❌ Administrators can't be timed out (Fluxer doesn't allow it). Remove their admin role first, or use a kick or ban.");
  }

  const tag = target ? userTag(target.user) : targetId;
  const targetNames = namesOf(target); // before acting: the library forgets a kicked/banned user
  const auditReason = `${userTag(message.author)}: ${reason}`;
  const dm = opts.silent ? async () => {} : (text) => target?.user.createDM().then((c) => c.send(text)).catch(() => {});

  // On success: post the result in the channel (not as a reply, since the command is deleted) and delete the command.
  // Successful action: remember it for %u, with the alias violation it counted (stored now).
  const rec = (r) => {
    if (esc) addViolation(esc.violation.key, esc.violation.at, esc.violation.expires, name === 'k' || name === 'b');
    record(guild.id, mod.id, { ...r, msg: message.id, violation: esc?.violation });
  };
  const done = async (text) => {
    // Used by reply on an offending message (also via %a): delete it, only if it's the punished user's.
    if (['w', 't', 'k', 'b'].includes(name) && replied?.author?.id === targetId) await replied.delete().catch(() => {});
    await message.send(text);
    await message.delete().catch(() => {}); // needs Manage Messages
  };

  try {
    switch (name) {
      case 'n': { // silent: no DM, no reply
        if (reason === 'No reason provided') return message.reply(`Usage: \`${PREFIX}n <user> <note>\``);
        const notes = loadJson(NOTE_FILE), at = new Date().toISOString();
        (notes[`${guild.id}:${targetId}`] ??= []).push({ text: reason, by: message.author.id, at });
        writeJson(NOTE_FILE, notes, 2);
        rec({ action: 'n', target: targetId, tag, at });
        return message.delete().catch(() => {});
      }
      case 'dw': case 'dn': { // not undoable, like the web UI's Clear all
        const [file, what] = name === 'dw' ? [WARN_FILE, 'warning'] : [NOTE_FILE, 'note'];
        const all = loadJson(file), k = `${guild.id}:${targetId}`, list = all[k] ?? [];
        if (!list.length) return message.reply(`❌ **${tag}** has no ${what}s in this server.`);
        const every = typed === 'No reason provided', i = Number(typed);
        if (!every && !(Number.isInteger(i) && i >= 1 && i <= list.length)) return message.reply(`Usage: \`${PREFIX}${command.usage}\`. The number is the one \`${PREFIX}l\` shows (1 to ${list.length}); leave it out to delete them all.`);
        if (every || list.length === 1) delete all[k]; else list.splice(i - 1, 1);
        writeJson(file, all, 2);
        record(guild.id, mod.id, { action: name, msg: message.id }); // marker only, like %u's
        return done(every ? `🗑️ Deleted all ${list.length} ${what}(s) of **${tag}**.` : `🗑️ Deleted ${what} #${i} of **${tag}**.`);
      }
      case 'w': {
        const { at, count, auto } = await warnMember({ guild, target, targetId, reason, by: message.author.id, dm, autoActions: opts.autoActions });
        rec({ action: 'w', target: targetId, tag, at, auto: auto.applied, autoAt: auto.at });
        return done(`⚠️ Warned **${tag}** (warning #${count}): ${reason}${auto.text ?? ''}`);
      }
      case 't':
        await target.timeout(duration, auditReason);
        rec({ action: 't', target: targetId, tag, at: logAction(guild.id, targetId, { action: 't', dur: durText, reason, by: message.author.id }) });
        await dm(`🔇 You were timed out in **${guild.name}** for ${durText}: ${reason}`);
        return done(`🔇 Timed out **${tag}** until <t:${Math.floor((Date.now() + duration) / 1000)}:f>: ${reason}`);
      case 'k':
        await dm(`👢 You were kicked from **${guild.name}**: ${reason}`); // DM first, before we lose a shared server
        await target.kick(auditReason);
        noteAction(guild, message.author.id, 'remove', message.client, opts); // anti-nuke: the audit log shows Onyx, not the mod
        rec({ action: 'k', target: targetId, tag, at: logAction(guild.id, targetId, { action: 'k', reason, by: message.author.id }) });
        await done(pickMessage(opts.kickBanMessages, '👢 Kicked **{user}**: {reason}', { user: tag, reason, mod: userTag(message.author), action: 'kicked' }));
        return purge(guild, targetId, PURGE_MS); // after the reply: across every channel it can take minutes
      case 'b':
        await dm(`🔨 You were banned from **${guild.name}**${durText ? ` for ${durText}` : ''}: ${reason}`);
        await guild.ban(targetId, banOptions(auditReason, durText)); // Fluxer purges server-side
        noteAction(guild, message.author.id, 'remove', message.client, opts);
        rec({ action: 'b', target: targetId, tag, at: logAction(guild.id, targetId, { action: 'b', dur: durText ?? undefined, reason, by: message.author.id, names: targetNames }) });
        return done(pickMessage(opts.kickBanMessages, `🔨 Banned **{user}**${durText ? ` for ${durText}` : ''}: {reason}`, { user: tag, reason, mod: userTag(message.author), action: durText ? `banned for ${durText}` : 'banned' }));
      case 'rn': { // %rn <user> [new name] or %rn <user> "<new name>" <reason>
        const rest = args.slice(args[0] && parseUserMention(args[0]) === targetId ? 1 : 0).join(' ').trim();
        const [template, why] = rest.startsWith('"') ? nickArg(rest) ?? [rest, ''] : [rest, ''];
        const old = target.nick ?? null, nick = nickFrom(template, target) || null;
        await target.edit({ nick, reason: `${userTag(message.author)}: ${why || 'rename'}` });
        rec({ action: 'rn', target: targetId, tag, old });
        if (why) await dm(`✏️ Your nickname in **${guild.name}** was ${nick ? `changed to **${nick}**` : 'removed'}: ${why}`);
        return done(nick ? `✏️ Renamed **${tag}** to **${nick}**.` : `✏️ Removed the nickname of **${tag}**.`);
      }
      case 'ub': // no DM: we likely share no server with them
        await guild.unban(targetId, auditReason);
        rec({ action: 'ub', target: targetId, tag, at: logAction(guild.id, targetId, { action: 'ub', reason, by: message.author.id }) });
        return done(`✅ Unbanned **${tag}**: ${reason}`);
    }
  } catch (err) {
    console.error(err);
    return message.reply(`❌ Failed: ${err.message}`);
  }
}

/** Run one command line (with or without the prefix) as `message`'s author, for scripts: { ok, text } with what it posted. */
async function runAs(message, line, PREFIX, opts) {
  const { content, reply, send, chainNote } = message, out = [];
  let worked = null; // like runChain: worked = posted something that isn't an error
  const note = (t) => { worked = worked !== false && !isError(t); out.push(typeof t === 'string' ? t : t?.content ?? ''); chainNote?.(t); };
  line = String(line ?? '').trim();
  message.content = PREFIX + (line.startsWith(PREFIX) ? line.slice(PREFIX.length) : line);
  message.chainNote = note;
  message.send = (t) => (note(t), send.call(message, t));
  message.reply = (t) => (note(t), reply.call(message, t).catch(() => send.call(message, t))); // an earlier command may have deleted it
  try { await command(message, PREFIX, opts); } catch (e) { worked = false; out.push(`❌ ${e.message}`); console.error(e); }
  finally { Object.assign(message, { content, reply, send, chainNote }); }
  return [worked === true, out.join('\n')];
}

const SCRIPT_DEPTH = 3;
/**
 * A custom script (Lua, from the web UI): runs as whoever typed it, so each command it calls checks their permissions.
 * Lua gets the context (args, text, author, channel, guild, reply_to, prefix) and the API below, plus one function per
 * command (COMMANDS[k].lua, LUA_OTHER) returning ok, text.
 */
async function scriptCommand(message, name, code, args, PREFIX, opts) {
  const depth = (opts.scriptDepth ?? 0) + 1;
  if (depth > SCRIPT_DEPTH) return message.reply(`❌ \`${PREFIX}${name}\`: scripts can only run each other ${SCRIPT_DEPTH} deep.`);
  const guild = message.guild, sub = { ...opts, scriptDepth: depth };
  const str = (t) => String(t ?? '').slice(0, 2000); // message length limit
  const run = (line) => runAs(message, line, PREFIX, sub);
  const api = {
    run,
    reply: (t) => message.reply(str(t)).catch(() => message.send(str(t))).then(() => {}), // the message may be deleted by now
    send: async (t, channelId) => {
      if (channelId == null) return message.send(str(t)).then(() => {});
      if (!guild.channels.get(String(channelId))) throw new Error('send: that channel is not in this server');
      if (!opts.silent) await message.client.channels.send(String(channelId), str(t));
    },
    print: (...a) => message.send(str(a.map((x) => String(x ?? 'nil')).join('\t'))).then(() => {}),
    dm: async (userId, t) => {
      const m = await guild.members.resolve(String(userId)).catch(() => null);
      if (!m) throw new Error('dm: that user is not in this server');
      if (!opts.silent) await m.user.createDM().then((c) => c.send(str(t)));
    },
    react: (emoji) => message.react(String(emoji)).then(() => {}),
    delete: () => message.delete().then(() => {}, () => {}),
    sleep: (s) => new Promise((r) => setTimeout(r, Math.min(Number(s) * 1000 || 0, SCRIPT_TIMEOUT_MS))),
  };
  const cmdText = (key, a) => [key, ...a.map((x) => String(x ?? ''))].join(' ');
  for (const [key, c] of Object.entries(COMMANDS)) api[c.lua] = (...a) => run(cmdText(key, a));
  for (const [key, lua] of Object.entries(LUA_OTHER)) api[lua] = (...a) => run(cmdText(key, a));
  const author = message.author;
  try {
    await runLua(code, api, {
      args, text: args.join(' '), prefix: PREFIX, channel: message.channelId, reply_to: message.referencedMessage?.author?.id ?? null,
      author: { id: author.id, name: userTag(author) }, guild: { id: guild.id, name: guild.name },
    });
  } catch (e) {
    return api.reply(`❌ \`${PREFIX}${name}\` failed: ${e.message}`);
  }
}

export const status = { state: 'stopped', user: null, error: null };
let client = null;
let presenceTimer = null;
let timerTimer = null; // timed pauses, temporary roles, reminders (timers.js)
let ticketTimer = null, threadTimer = null; // close silent and idle tickets / lock quiet comment threads, every minute

/** Channels and roles the bot can see, for the web UI pickers: { channels: [{ id, name, type, guild }], roles: [{ id, name, guild }] }. */
export function listGuildItems() {
  if (status.state !== 'online') return { channels: [], roles: [] };
  const channels = client.guilds.map((g) => g.channels.map((c) => ({ id: c.id, name: c.name, type: c.type, guild: g.name, guildId: g.id, pos: c.position ?? 0 }))).flat()
    .sort((a, b) => a.guild.localeCompare(b.guild) || a.pos - b.pos);
  const roles = client.guilds.map((g) => [...g.roles.values()].filter((r) => r.id !== g.id).map((r) => ({ id: r.id, name: r.name, guild: g.name, guildId: g.id, pos: r.position, color: r.color || 0 }))).flat()
    .sort((a, b) => a.guild.localeCompare(b.guild) || b.pos - a.pos);
  return { channels, roles };
}

// Usernames for the web UI: members, the client's user cache, else looked up (also for users who left or are banned).
// shortcut: lookups are kept in memory until restart; a renamed user shows the old name until then.
// Kept on disk so a restart doesn't look everyone up again. shortcut: a renamed user keeps the old name here until removed from the file.
export const NAME_FILE = process.env.ONYX_NAME_FILE ?? new URL('./usernames.json', import.meta.url);
// userId -> username#1234, or null if the lookup failed; plain usernames were saved before discriminators: looked up again.
const looked = new Map(Object.entries(loadJson(NAME_FILE)).filter(([, n]) => n === null || n.includes('#')));
const missing = new Set();
/** A user's username#1234 if known now, else null (and queued for fetchMissingNames). */
export function memberName(guildId, userId) {
  if (status.state !== 'online' || !userId) return null;
  const n = userTag(client.guilds.get(guildId)?.members.get(userId)?.user ?? client.users.get(userId)) ?? looked.get(userId);
  if (n === undefined) missing.add(userId);
  return n ?? null;
}
let fetching = false;
/**
 * Look up, in the background, the users memberName didn't know, so the next page load shows their names. One run at a
 * time; paced by the rate limit gate, so it never blocks a page or bursts at Fluxer.
 */
export async function fetchMissingNames() {
  if (fetching || status.state !== 'online') return;
  fetching = true;
  try {
    while (missing.size && status.state === 'online') {
      const id = missing.values().next().value;
      missing.delete(id);
      if (!/^\d{15,}$/.test(id) || looked.has(id)) continue;
      await client.users.fetch(id).then((u) => looked.set(id, userTag(u) ?? null), (e) => { if (e?.statusCode !== 429) looked.set(id, null); });
      if (looked.size % 20 === 0) writeJson(NAME_FILE, Object.fromEntries(looked)); // now and then, not per user
    }
    writeJson(NAME_FILE, Object.fromEntries(looked));
  } finally { fetching = false; }
}

// "Check everyone now" (AutoMod page), per community: { state: 'running'|'done'|'error', done, matched, total, at, error }.
export const nameChecks = {};
/** Start checking every member's names in `guildId` (in the background). Returns an error text, or null if started. */
export function startNameCheck(guildId, opts) {
  const g = status.state === 'online' && client.guilds.get(guildId);
  if (!g) return 'The bot is not online in this community.';
  if (nameChecks[guildId]?.state === 'running') return 'A check is already running.';
  const p = (nameChecks[guildId] = { state: 'running', done: 0, matched: 0, total: g.memberCount, at: new Date().toISOString(), last: Date.now() });
  checkAllNames(g, client, opts, p).then(() => { p.state = 'done'; }, (e) => { console.error(e); Object.assign(p, { state: 'error', error: e.message }); });
  return null;
}

/** Servers the bot is in, for the dashboard: [{ id, name, members, online, channels: Map(id -> name) }]. */
/** A post in one of Settings › General's comment channels that pings a role, @everyone or @here gets a "Comments" thread, with its slowmode (default 10m). */
export async function commentThread(m, opts) {
  const chans = String(opts.commentChannels ?? '').match(/\d{15,}/g);
  if (!chans?.includes(m.channelId) || !(m.mentionEveryone || m.mentionRoles?.length)) return;
  const thread = await m.startThread({ name: 'Comments', autoArchiveDuration: hideAfter(lockMs(opts)), rateLimitPerUser: parseSlow(opts.commentSlowmode?.trim() || '10m') ?? 600, reason: 'Comments on an announcement' });
  // Normal members (@everyone + Settings › Moderation's normal member role) who see the post but can't send there can't comment either.
  // shortcut: Fluxer has no separate thread permission, so this assumes threads follow the channel's Send Messages.
  const ch = m.guild?.channels?.get(m.channelId), role = opts.purgeRole?.trim();
  if (opts.commentWarn !== false && ch && visibleTo(m.guild, ch, role) && !visibleTo(m.guild, ch, role, PermissionFlags.ViewChannel | PermissionFlags.SendMessages)) {
    await thread.send({ content: `⚠️ Members who can see <#${m.channelId}> don't have the Send Messages permission there, so they can't comment in this thread. Give them Send Messages in the channel, or stop comment threads for it (web UI › Settings › General).`, allowedMentions: { parse: [] } });
  }
}

/**
 * Lock (and archive) the bot's "Comments" threads in each community's comment channels once nobody has posted in one for
 * `commentLock` (Settings › General; default 30m, "off" for never). Run every minute. Nothing is stored: active threads are
 * listed from Fluxer each time.
 */
/** A community's comment thread lock time in ms (Settings › General, default 30m), or 0 for never. */
const lockMs = (opts) => (/^(off|0)$/i.test(opts.commentLock?.trim() ?? '') ? 0 : parseDuration(opts.commentLock?.trim() || '30m') ?? 0);
/**
 * "Hide after inactivity" for a thread locked after `ms`: Fluxer's shortest choice (1h, 1d, 3d, 1w) that isn't shorter, so
 * the thread is still listed as active when it's due to lock (a hidden one isn't seen, so never locked). Never: 1 week.
 */
export const hideAfter = (ms) => [60, 1440, 4320, 10080].find((min) => ms && min * 60e3 >= ms) ?? 10080;
export async function lockIdleThreads(c, guilds = {}, now = Date.now()) {
  for (const g of c.guilds.values()) {
    const opts = guilds[g.id] ?? {}, chans = String(opts.commentChannels ?? '').match(/\d{15,}/g);
    const lock = lockMs(opts);
    if (!chans || !lock) continue;
    const { threads } = await g.fetchActiveThreads();
    for (const t of threads) {
      if (t.locked || t.ownerId !== c.user?.id || !chans.includes(t.parentId)) continue;
      const last = Number((BigInt(t.lastMessageId ?? t.id) >> 22n) + 1420070400000n); // the newest message's time (or the thread's)
      if (now - last < lock) continue;
      await t.edit({ locked: true, archived: true, reason: 'Comments: nothing posted for a while' }).catch((e) => console.error(`lock thread ${t.id}: ${e.message}`));
    }
  }
}

const adminCache = new Map(); // userId -> { at, ids }
/** IDs of the communities where `userId` is the owner or has Administrator (who can edit them in the web UI). Kept a minute. */
export async function adminGuilds(userId, guilds = status.state === 'online' ? [...client.guilds.values()] : []) {
  if (!/^\d{15,}$/.test(String(userId))) return [];
  const hit = adminCache.get(userId);
  if (hit && Date.now() - hit.at < 60e3) return hit.ids;
  const ids = [];
  let failed = false;
  for (const g of guilds) {
    if (g.ownerId === userId) { ids.push(g.id); continue; }
    const m = g.members.get(userId) ?? (await g.members.resolve(userId).catch((e) => { if (e?.statusCode !== 404) failed = true; return null; }));
    if (m?.permissions?.has(PermissionFlags.Administrator)) ids.push(g.id);
  }
  if (!failed) adminCache.set(userId, { at: Date.now(), ids }); // a failed lookup (rate limit): asked again next time
  return ids;
}

export function listGuilds() {
  if (status.state !== 'online') return [];
  return client.guilds.map((g) => ({ id: g.id, name: g.name, members: g.memberCount, online: g.onlineCount, channels: new Map(g.channels.map((c) => [c.id, c.name])) }));
}

/** Text channels the bot can see: [{ id, name, guild }]. */
export function listChannels() {
  if (status.state !== 'online') return [];
  return client.guilds.map((g) => g.channels.filter((c) => c.isTextBased()).map((c) => ({ id: c.id, name: c.name, guild: g.name, pos: c.position ?? 0 })))
    .flat().sort((a, b) => a.guild.localeCompare(b.guild) || a.pos - b.pos);
}

/** Build { content, embeds } from form fields: title, description, url, color, image, thumbnail, author, footer, timestamp. */
function buildPayload(content, e) {
  if (status.state !== 'online') throw new Error('Bot is not online');
  const embeds = [];
  if (['title', 'description', 'image', 'thumbnail', 'author', 'footer'].some((k) => e[k])) {
    const b = new EmbedBuilder();
    if (e.title) b.setTitle(e.title);
    if (e.description) b.setDescription(e.description);
    if (e.url) b.setURL(e.url);
    if (e.color) b.setColor(e.color);
    if (e.image) b.setImage(e.image);
    if (e.thumbnail) b.setThumbnail(e.thumbnail);
    if (e.author) b.setAuthor({ name: e.author });
    if (e.footer) b.setFooter({ text: e.footer });
    // timestamp is 'now' or an ISO date (kept from the original message when editing)
    if (e.timestamp) b.setTimestamp(e.timestamp === 'now' ? undefined : new Date(e.timestamp));
    embeds.push(b);
  }
  if (!content && !embeds.length) throw new Error('Nothing to send: add text or an embed');
  return { content, embeds };
}

/** Post a "react to open a ticket" panel and add the 🎫 reaction for members to click. */
export async function sendTicketPanel(channelId, title, description) {
  const m = await sendMessage(channelId, '', { title: title || '🎫 Support tickets', description: description || `React with ${TICKET_EMOJI} to open a private ticket with staff.`, color: '#5865f2' });
  await m.react(TICKET_EMOJI);
  return m;
}

/** Posts a reaction role panel ("<emoji> <role>" lines) and reacts with each emoji. Returns { id, roles: { emojiKey: roleId } }. */
export async function sendReactionRolePanel(channelId, title, description, lines) {
  const guild = client?.guilds.find((g) => g.channels.has(channelId));
  if (!guild) throw new Error('the bot is offline or not in that channel\'s community');
  const { pairs, errors } = parseReactionRoles(guild, lines);
  const me = await guild.members.fetchMe(), myTop = Math.max(0, ...me.roles.cache.map((r) => r.position));
  for (const { role } of pairs) if (role.position >= myTop) errors.push(`I can't give **${role.name}**: it's equal to or above my highest role`);
  if (errors.length) throw new Error(errors.join(' | '));
  const list = pairs.map((p) => `${p.emoji} <@&${p.role.id}>`).join('\n');
  const m = await sendMessage(channelId, '', { title: title || '🎭 Pick your roles', description: `${description ? `${description}\n\n` : ''}${list}`, color: '#5865f2' });
  for (const p of pairs) await m.react(p.emoji);
  return { id: m.id, roles: Object.fromEntries(pairs.map((p) => [p.key, p.role.id])) };
}

export async function sendMessage(channelId, content, e = {}) {
  const { embeds } = buildPayload(content, e);
  return client.channels.send(channelId, { content: content || undefined, embeds });
}

// "https://.../channels/<guild>/<channel>/<message>" or a bare message ID -> { channel, message }
export function parseMessageRef(ref, fallbackChannel) {
  const ids = String(ref ?? '').match(/\d{15,}/g) ?? [];
  if (ids.length >= 2) return { channel: ids.at(-2), message: ids.at(-1) };
  return { channel: fallbackChannel?.trim(), message: ids[0] };
}

/** Fetch one of the bot's own messages, as form fields for the editor. */
export async function loadMessage(channelId, messageId) {
  if (status.state !== 'online') throw new Error('Bot is not online');
  const m = await client.channels.fetchMessage(channelId, messageId);
  if (m.author.id !== client.user?.id) throw new Error('That message was not sent by the bot, so it cannot be edited');
  const e = m.embeds[0] ?? {};
  return {
    channel: channelId, messageId, content: m.content ?? '',
    title: e.title, url: e.url, description: e.description, author: e.author?.name, footer: e.footer?.text,
    image: e.image?.url, thumbnail: e.thumbnail?.url, timestamp: e.timestamp?.toISOString(),
    color: e.color != null ? '#' + e.color.toString(16).padStart(6, '0') : undefined,
  };
}

export async function editMessage(channelId, messageId, content, e = {}) {
  const { embeds } = buildPayload(content, e);
  const m = await client.channels.fetchMessage(channelId, messageId);
  return m.edit({ content: content || null, embeds }); // empty embeds removes an embed the user cleared
}

// The newest message the bot has seen, { id }: where catchUp starts after being offline.
export const SEEN_FILE = process.env.ONYX_SEEN_FILE ?? new URL('./lastseen.json', import.meta.url);
const CATCHUP_PAGES = 10;

/**
 * Run AutoMod on the messages sent after message `after` in every text channel, oldest first. Returns how many were checked.
 * Commands in them are not run: a late purge, pause or ban would surprise everyone. `skip`: IDs already handled live.
 * `until`: stop before this message ID (a bounded re-check), with no page limit.
 * shortcut: unbounded, at most CATCHUP_PAGES x 100 messages per channel, starting from the oldest missed; raise it for busier servers.
 */
export async function catchUp(client, guilds, after, skip = new Set(), until = null) {
  let n = 0;
  for (const g of client.guilds.values()) {
    const { prefix, jtc, ...opts } = guilds[g.id] ?? {};
    for (const ch of g.channels.values()) {
      if (!ch.isTextBased?.() || !ch.messages) continue;
      let from = after;
      for (let page = 0, end = false; !end && (until || page < CATCHUP_PAGES); page++) {
        const batch = await ch.messages.fetch({ limit: 100, after: from }).then((b) => [...b.values()], () => []); // no access: skip
        batch.sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
        for (const m of batch) {
          if (until && BigInt(m.id) >= BigInt(until)) { end = true; break; }
          if (BigInt(m.id) <= BigInt(after) || m.author.bot || skip.has(m.id)) continue;
          skip.add(m.id);
          m.guildId ??= g.id; // messages fetched over REST come without it
          n++;
          // Like a live message: AutoMod, then (if it's still there) the repo scan.
          const blocked = (m2) => runAutomod(m2, opts).then((b) => b || checkPastes(m2, opts)).catch((e) => (console.error(e), false));
          if (!(await blocked(m))) await checkRepos(m, opts).catch((e) => console.error(e));
        }
        if (end || batch.length < 100) break;
        from = batch.at(-1).id;
      }
    }
  }
  return n;
}

/** (Re)start the bot with the given config. Safe to call repeatedly. `guilds`: each community's settings, { guildId: { prefix, jtc, ... } }. */
export async function startBot({ token, guilds = {} }) {
  if (client) await client.destroy().catch(() => {});
  client = null;
  Object.assign(status, { state: 'stopped', user: null, error: null });
  if (!token) return;
  // rest: the gate does the retrying, so a 429 pauses everything. waitForGuilds: without it Ready fires while guilds are empty
  // stubs, so the catch-up scan saw no channels and messages sent during a restart were never checked.
  // shortcut: a guild that never arrives after READY delays Ready (and queued events) forever; add a timeout if that happens.
  const c = (client = new Client({ rest: { retries: 0 }, waitForGuilds: true }));
  clearInterval(ticketTimer);
  ticketTimer = setInterval(() => { if (client === c && status.state === 'online') closeIdleTickets(c, guilds).catch((e) => console.error(e)); }, 60e3);
  clearInterval(timerTimer);
  timerTimer = setInterval(() => { if (client === c && status.state === 'online') runTimers(c, guilds).catch((e) => console.error(e)); }, TICK_MS);
  // Notifications and reports, also in the staff channel picked in Settings › Moderation. No pings: they quote members.
  alerts.post = (guildId, content) => {
    const ch = guilds[guildId]?.alertChannel;
    if (ch) c.channels.send(ch, { content, allowedMentions: { parse: [] } }).catch((e) => console.error(`notification alert: ${e.message}`));
  };
  clearInterval(threadTimer);
  threadTimer = setInterval(() => { if (client === c && status.state === 'online') lockIdleThreads(c, guilds).catch((e) => console.error(`comment threads: ${e.message}`)); }, 60e3);
  gate(c.rest);
  // Staff presence: Fluxer doesn't push it to bots, but answers a member request with presences (only online ones listed).
  // fluxerjs drops those from its chunk event, so they're read from the raw gateway dispatch.
  // shortcut: polls the first 100 tracked staff (one request's limit); batch the IDs if a community has more.
  clearInterval(presenceTimer);
  presenceTimer = setInterval(() => {
    if (client !== c || status.state !== 'online') return;
    for (const g of c.guilds.values()) {
      const ids = trackedStaff(g.id).slice(0, 100);
      if (ids.length) try { c.requestGuildMembers({ guildId: g.id, userIds: ids, presences: true, nonce: 'onyx-presence' }); } catch (e) { console.error(`presence poll: ${e.message}`); }
    }
  }, POLL_MS);
  const watched = new WeakSet();
  c.on(Events.Ready, () => {
    if (c._ws && !watched.has(c._ws)) {
      watched.add(c._ws);
      c._ws.on('dispatch', ({ payload: p }) => {
        if (p.t === 'GUILD_MEMBERS_CHUNK' && p.d?.nonce === 'onyx-presence') onPresence(p.d.guild_id, (p.d.presences ?? []).filter((x) => x.status && x.status !== 'offline' && x.status !== 'invisible').map((x) => x.user?.id).filter(Boolean));
      });
    }
    Object.assign(status, { state: 'online', user: userTag(c.user) });
    console.log(`Logged in as ${userTag(c.user)}`);
    // shortcut: waits 15s for guild voice states before deleting empty temp channels; a slower sync could delete an occupied one.
    setTimeout(() => client === c && cleanup(c), 15e3);
    for (const g of c.guilds.values()) { pruneInvites(g, guilds[g.id]?.inviteKeep); backfillRoles(g, c); }
  });
  c.on(Events.InviteCreate, (i) => { const g = c.guilds.get(i.guildSnapshot?.id); if (g) pruneInvites(g, guilds[g.id]?.inviteKeep); });
  const hubs = parseHubs(Object.values(guilds).map((g) => g.jtc).join(',')); // channel IDs are unique across communities
  c.on(Events.VoiceStatesSync, onVoiceSync);
  c.on(Events.VoiceStateUpdate, (s) => onVoiceState(c, s, hubs).catch((e) => console.error(e)));
  c.on(Events.GuildMemberAdd, (m) => onJoin(m.guild.id));
  c.on(Events.GuildMemberAdd, (m) => onMemberLog(c, m, true, guilds));
  c.on(Events.GuildMemberAdd, (m) => onWelcome(c, m, guilds[m.guild.id]).catch((e) => console.error(`welcome: ${e.message}`)));
  c.on(Events.GuildMemberRemove, (m) => onMemberLog(c, m, false, guilds));
  c.on(Events.MessageDelete, (m) => onDelete(c, m, guilds));
  c.on(Events.MessageDeleteBulk, (p) => onBulkDelete(c, p, guilds));
  c.on(Events.MessageUpdate, (old, m) => onEditLog(c, old, m, guilds));
  // AutoMod's member name rules: on joining, and when a name changes (not on every other member update).
  const nameCheck = (m) => checkName(m, c, guilds[m.guild.id] ?? {}).catch((e) => console.error(e));
  // Notifications (ban evasion, impersonation, returning offenders, raids): same moments.
  const notifyCheck = (m, joined) => { try { checkMember(m, joined, guilds[m.guild.id] ?? {}); } catch (e) { console.error(e); } };
  const namesChanged = nameTracker();
  c.on(Events.GuildMemberAdd, (m) => { namesChanged(null, m); nameCheck(m); notifyCheck(m, true); });
  c.on(Events.GuildMemberUpdate, (old, m) => { if (namesChanged(old, m)) { nameCheck(m); notifyCheck(m, false); } });
  c.on(Events.MessageReactionAdd, (p) => onTicketReaction(c, p, guilds).catch((e) => console.error(e))); // reads guilds live: new panels work without a restart
  c.on(Events.MessageReactionAdd, (p) => onReactionRole(c, p, guilds, true).catch((e) => console.error(`reaction role: ${e.message}`)));
  c.on(Events.MessageReactionRemove, (p) => onReactionRole(c, p, guilds, false).catch((e) => console.error(`reaction role: ${e.message}`)));
  c.on(Events.MessageReactionAdd, (p) => { // reaction spam (Notifications)
    const g = p.reaction?.guild;
    if (!g || p.user?.bot || p.userId === c.user?.id) return;
    try { checkReaction(g, p.member ?? g.members.get?.(p.userId), p.userId, p.channelId, p.messageId, guilds[g.id]?.purgeRole); } catch (e) { console.error(e); }
  });
  c.on(Events.GuildMemberRemove, (m) => { onLeave(m.guild.id); staffLeft(m, c, guilds[m.guild.id] ?? {}).catch((e) => console.error(e)); });
  c.on(Events.GuildAuditLogEntryCreate, (e) => { // anti-nuke: bans, kicks, prunes, channel and role deletions by people
    const g = e.guildId && c.guilds.get(e.guildId);
    if (g && AUDIT_KINDS[e.actionType]) noteAction(g, e.userId, AUDIT_KINDS[e.actionType], c, guilds[g.id] ?? {});
    if (g && e.userId && e.userId !== c.user?.id && isStaff(g, e.userId, g.members.get?.(e.userId))) onModActivity(g.id, e.userId); // actions in Fluxer itself
    if (g) try { logAudit(e, g, c); onAuditRoles(e, g, c); } catch (err) { console.error(err); } // moderation history, who gave roles
  });
  c.on(Events.MessageCreate, (m) => { if (m.guild && !m.author.bot) { onMessage(m.guild.id, m.channelId, m.author.id); if (isStaff(m.guild, m.author.id, m.member)) onModActivity(m.guild.id, m.author.id); notePost(m.guild.id, m.author.id, m.channelId); } });
  // Messages missed while offline (restart, lost connection): AutoMod checks them once we're back.
  const busy = new Set(); // IDs handled while a catch-up runs, so a message is never handled both live and by the scan
  let scanning = false;
  // Until a catch-up finishes, live messages don't move the saved position: a restart mid-scan redoes the gap instead of losing it.
  let hold = true, newest = null;
  const scan = async () => {
    if (scanning) return;
    const seen = loadJson(SEEN_FILE);
    if (!seen.id) { hold = false; return; } // no ID yet: first run, nothing was missed
    scanning = true;
    try {
      let n = await catchUp(c, guilds, seen.id, busy);
      // recheck { from, to }: a one-off range set by hand in lastseen.json, dropped once done.
      if (seen.recheck) n += await catchUp(c, guilds, seen.recheck.from, busy, seen.recheck.to);
      if (n) console.log(`Caught up: AutoMod checked ${n} missed message(s)`);
      writeJson(SEEN_FILE, { id: newest && BigInt(newest) > BigInt(seen.id) ? newest : seen.id });
      hold = false;
    } catch (e) { console.error(e); } finally { scanning = false; busy.clear(); newest = null; }
  };
  c.on(Events.Ready, scan); // not on Resumed: a resume replays the missed events itself
  c.on(Events.MessageCreate, (m) => {
    if (!m.guild) return;
    if (scanning) { if (busy.has(m.id)) return; busy.add(m.id); }
    // Written per message, so a restart resumes exactly here; while held, kept for when the catch-up finishes.
    if (hold) { if (!newest || BigInt(m.id) > BigInt(newest)) newest = m.id; }
    else if (BigInt(m.id) > BigInt(loadJson(SEEN_FILE).id ?? 0)) writeJson(SEEN_FILE, { id: m.id });
    const { prefix, jtc, ...opts } = guilds[m.guild.id] ?? {}; // opts: the community's other settings
    commentThread(m, opts).catch((e) => console.error(`comments thread in ${m.channelId}: ${e.message}`)); // any author: Onyx's own posts too
    handleNew(m, prefix || '%', opts).catch((e) => console.error(e));
  });
  c.on(Events.MessageUpdate, (old, m) => onEdit(c, old, m, guilds).catch((e) => console.error(e)));
  status.state = 'connecting';
  try {
    await c.login(token);
  } catch (err) {
    console.error(err);
    if (client === c) Object.assign(status, { state: 'error', error: err.message });
    // Network errors (DNS not up yet at boot) retry; a bad token doesn't, so it can't loop.
    if ((err.cause ?? err).syscall) setTimeout(() => { if (client === c) startBot({ token, guilds }).catch((e) => console.error(e)); }, 15e3);
  }
}
