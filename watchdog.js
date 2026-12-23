// Anti-nuke: a member who bans/kicks more than LIMITS.remove people, deletes more than LIMITS.channel channels or
// LIMITS.role roles, or prunes members, within WINDOW_MS loses every role (below Onyx's) with a moderation permission,
// and staff are alerted (Settings › Moderation, else a DM to the owner). Counts what they do themselves (the audit
// log) and through Onyx's %k / %b. The owner, Onyx itself and the community's whitelisted users are never stripped.
import { PermissionFlags as P } from '@fluxerjs/core';

const WINDOW_MS = 10 * 60e3;
export const LIMITS = { remove: 5, channel: 2, role: 1, prune: 0 }; // more than this within WINDOW_MS trips it
export const AUDIT_KINDS = { 20: 'remove', 22: 'remove', 21: 'prune', 12: 'channel', 32: 'role' }; // audit log action types
// Per-community limits (Settings › Moderation, editable only by whitelisted admins and the bot owner); blank = LIMITS.
export const LIMIT_KEYS = { remove: 'nukeRemove', channel: 'nukeChannel', role: 'nukeRole', prune: 'nukePrune' };
export const limitFor = (kind, opts = {}) => { const v = String(opts[LIMIT_KEYS[kind]] ?? '').trim(); return v ? Number(v) : LIMITS[kind]; };
/** Never stripped: the community's own list (`nukeWhitelist`, user IDs; edited by the same people as the limits). */
export const whitelisted = (userId, opts = {}) => (String(opts.nukeWhitelist ?? '').match(/\d{15,}/g) ?? []).includes(userId);
const WHAT = { remove: 'banned or kicked', channel: 'deleted', role: 'deleted', prune: 'pruned' };
const NOUN = { remove: 'members', channel: 'channels', role: 'roles', prune: 'members (prune)' };
export const POWER = ['Administrator', 'ManageGuild', 'ManageRoles', 'ManageChannels', 'ManageWebhooks', 'BanMembers', 'KickMembers', 'ModerateMembers', 'ManageMessages']
  .reduce((a, k) => a | P[k], 0n);

const recent = new Map(); // guildId:userId:kind -> [times]
const tripped = new Set(); // guildId:userId already stripped in this window: one alert per burst
export const resetCounts = () => { recent.clear(); tripped.clear(); }; // for tests

/** Count one action by `userId`; strips their roles and alerts when it goes over a limit. Never throws. */
export async function noteAction(guild, userId, kind, client, opts = {}) {
  if (!userId || !(kind in LIMITS) || userId === guild.ownerId || whitelisted(userId, opts) || userId === client.user?.id) return;
  const key = `${guild.id}:${userId}:${kind}`, now = Date.now();
  const times = (recent.get(key) ?? []).filter((t) => now - t < WINDOW_MS);
  times.push(now);
  recent.set(key, times);
  const who = `${guild.id}:${userId}`;
  if (times.length <= limitFor(kind, opts) || tripped.has(who)) return;
  tripped.add(who);
  setTimeout(() => tripped.delete(who), WINDOW_MS).unref?.();
  try { await strip(guild, userId, `${WHAT[kind]} ${times.length} ${NOUN[kind]} in ${WINDOW_MS / 60e3} minutes`, client, opts); } catch (e) { console.error(`watchdog: ${e.message}`); }
}

async function strip(guild, userId, why, client, opts) {
  const member = await guild.members.resolve(userId).catch(() => null);
  const me = guild.members.me ?? (await guild.members.fetchMe().catch(() => null));
  const myTop = Math.max(0, ...(me?.roles.roleIds ?? []).map((id) => guild.roles.get(id)?.position ?? 0));
  const roles = (member?.roles.roleIds ?? []).map((id) => guild.roles.get(id)).filter(Boolean);
  const power = roles.filter((r) => BigInt(r.permissions?.bitfield ?? 0) & POWER);
  const removable = power.filter((r) => r.position < myTop), stuck = power.filter((r) => r.position >= myTop);
  const ok = !removable.length || (await member.edit({ roles: roles.filter((r) => !removable.includes(r)).map((r) => r.id) }).then(() => true, (e) => (console.error(`watchdog strip: ${e.message}`), false)));
  const names = (rs) => rs.map((r) => `**${r.name}**`).join(', ');
  const done = !member ? "They're no longer in the server, so I couldn't remove their roles"
    : !ok ? `I couldn't remove their roles (${names(removable)}): check my permissions`
    : removable.length ? `I removed their roles: ${removable.map((r) => `<@&${r.id}>`).join(', ')}. If this was legitimate, reply %u to this message to give them back` : 'They had no moderation roles I could remove';
  const text = `🚨 **Anti-nuke:** <@${userId}> ${why}. ${done}.${stuck.length ? ` Roles above mine I can't touch: ${names(stuck)}.` : ''} Check the audit log.`;
  // The alert mentions the role picked in Settings (`nukePing`), else the owner; nobody else, whatever the names in it.
  const ping = opts.nukePing ? { content: `<@&${opts.nukePing}> ${text}`, allowedMentions: { roles: [opts.nukePing] } } : { content: `${text} <@${guild.ownerId}>`, allowedMentions: { users: [guild.ownerId] } };
  if (opts.nukeAlert) await client.channels.send(opts.nukeAlert, ping).catch((e) => console.error(`watchdog alert: ${e.message}`));
  else await guild.members.resolve(guild.ownerId).then((o) => o.user.createDM()).then((c) => c.send(text)).catch((e) => console.error(`watchdog DM: ${e.message}`));
}

/** The user and removed role IDs in an anti-nuke alert's text (what %u, replying to it, gives back), else null. */
export function parseAlert(text) {
  const m = text?.match(/🚨 \*\*Anti-nuke:\*\* <@(\d+)> .*?I removed their roles: ((?:<@&\d+>(?:, )?)+)\./);
  return m && { userId: m[1], roles: [...m[2].matchAll(/<@&(\d+)>/g)].map((x) => x[1]) };
}
