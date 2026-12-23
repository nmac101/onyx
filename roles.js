// %r: role info, a member's roles, or every role. %ra / %rr: give or take one or more roles.
import { PermissionFlags, parseUserMention } from '@fluxerjs/core';
import { noteRoles } from './roleadds.js';
import { logAction, parseDuration } from './bot.js';
import { addTimer, cancelRoles, stamp, timerMs } from './timers.js';
import { userTag } from './notify.js';

const topPos = (m) => (m.guild.ownerId === m.id ? Infinity : Math.max(0, ...m.roles.cache.map((r) => r.position)));
const byPos = (a, b) => b.position - a.position;

/** A role by <@&id>, ID or name (exact, else the only one starting with it; any case). Never @everyone. */
export function findRole(guild, text) {
  const roles = [...guild.roles.values()].filter((r) => r.id !== guild.id);
  const id = text.match(/^<@&(\d+)>$/)?.[1] ?? text, t = text.toLowerCase();
  const starts = roles.filter((r) => r.name?.toLowerCase().startsWith(t));
  return roles.find((r) => r.id === id) ?? roles.find((r) => r.name?.toLowerCase() === t) ?? (starts.length === 1 ? starts[0] : null);
}

/**
 * Role grants (Settings › Moderation): one per line, "<giver role>: <role>, <role>…", by name, ID or @mention. Members
 * with the giver role may %ra / %rr those roles without Manage Roles. Returns { grants: Map(giverId -> Set(roleId)), errors }.
 * `guild`: anything with `id` and `roles` (a Map), so the web UI can check a save against its role list.
 */
export function parseGrants(guild, text) {
  const grants = new Map(), errors = [];
  for (const line of String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean)) {
    const m = line.match(/^(.+?)\s*[:=]\s*(.+)$/);
    if (!m) { errors.push(`"${line}": write the giver role, a colon, then the roles it may give`); continue; }
    const giver = findRole(guild, m[1].trim());
    if (!giver) { errors.push(`"${line}": no role matches "${m[1].trim()}"`); continue; }
    for (const t of m[2].split(',').map((x) => x.trim()).filter(Boolean)) {
      const r = findRole(guild, t);
      if (r) (grants.get(giver.id) ?? grants.set(giver.id, new Set()).get(giver.id)).add(r.id);
      else errors.push(`"${line}": no role matches "${t}"`);
    }
  }
  return { grants, errors };
}
/** The roles `member` may give and take through role grants (any of their roles counts). */
export const grantable = (guild, member, text) => {
  const { grants } = parseGrants(guild, text), out = new Set();
  for (const id of member?.roles?.roleIds ?? []) for (const r of grants.get(id) ?? []) out.add(r);
  return out;
};

function roleInfo(role) {
  const bits = BigInt(role.permissions?.bitfield ?? 0);
  const perms = bits & PermissionFlags.Administrator ? ['Administrator (all)']
    : Object.entries(PermissionFlags).filter(([, b]) => (bits & b) === b && b).map(([n]) => n);
  return [`🎭 **${role.name}** (\`${role.id}\`)`,
    `Color: ${role.color ? `#${role.color.toString(16).padStart(6, '0')}` : 'none'} · Position: ${role.position} · Hoisted: ${role.hoist ? 'yes' : 'no'} · Mentionable: ${role.mentionable ? 'yes' : 'no'}`,
    `Permissions: ${perms.join(', ') || 'none'}`].join('\n').slice(0, 2000);
}

/** %members <role>: who has a role. Returns { text } or { error }. */
export async function membersCommand(guild, text, PREFIX) {
  if (!text) return { error: `Usage: \`${PREFIX}members <role>\`` };
  const role = findRole(guild, text);
  if (!role) return { error: `❌ No role matches \`${text.slice(0, 100)}\`.` };
  const found = [];
  for (let after; ;) { // from Fluxer, not the cache: it doesn't hold everyone
    const page = await guild.members.fetch({ limit: 1000, after });
    found.push(...page.filter((m) => m.roles.roleIds.includes(role.id)));
    if (page.length < 1000) break;
    after = page.at(-1).id;
  }
  let out = `🎭 **${found.length} member(s)** with **${role.name}**${found.length ? ': ' : ''}`;
  for (const [i, m] of found.entries()) {
    const next = `${i ? ', ' : ''}<@${m.id}> (${userTag(m.user)})`;
    if (out.length + next.length > 1950) { out += ` and ${found.length - i} more`; break; } // message length limit
    out += next;
  }
  return { text: out };
}

/**
 * %r [user | role], %ra <user> <role>, %rr <user> <role>. Returns { text } (to post), { error }, and for a change
 * `rec` (for %u).
 */
export async function roleCommand(message, name, args, replied, mod, PREFIX, opts = {}) {
  const guild = message.guild;
  let targetId = parseUserMention(args[0] ?? '');
  if (targetId) args = args.slice(1);
  else if (!args.length || name !== 'r') targetId = replied?.author?.id ?? null;
  let roleText = args.join(' ').trim(), until = null;
  // %ra <user> <role> 7d: temporary, unless the length is part of a role's name.
  const last = args.at(-1);
  if (name === 'ra' && args.length > 1 && parseDuration(last) && !findRole(guild, roleText.split(',').at(-1).trim())) {
    if (!timerMs(last)) return { error: '❌ A temporary role can last a year at most.' };
    until = Date.now() + timerMs(last);
    roleText = args.slice(0, -1).join(' ').trim();
  }

  if (name === 'r' && !targetId) {
    if (!roleText) {
      const names = [...guild.roles.values()].filter((r) => r.id !== guild.id).sort(byPos).map((r) => r.name);
      return { text: `🎭 **${names.length} role(s)** in **${guild.name}**: ${names.join(', ') || 'none'}`.slice(0, 2000) };
    }
    const role = findRole(guild, roleText);
    return role ? { text: roleInfo(role) } : { error: `❌ No role matches \`${roleText.slice(0, 100)}\`.` };
  }
  const usage = `Usage: \`${PREFIX}${name} <user> <role>\` or reply to a message with \`${PREFIX}${name} <role>\``;
  if (!targetId) return { error: usage };
  const target = await guild.members.resolve(targetId).catch(() => null);
  if (!target) return { error: '❌ That user is not in this server.' };
  const tag = userTag(target.user);
  if (name === 'r') {
    const names = [...target.roles.cache.values()].sort(byPos).map((r) => r.name);
    return { text: `🎭 **${tag}** has ${names.length} role(s): ${names.join(', ') || 'none'}`.slice(0, 2000), member: target };
  }

  if (!roleText) return { error: usage };
  // Several roles: separated by commas ("Verified, embed perms"), or role mentions / IDs separated by spaces.
  const parts = roleText.split(',').map((p) => p.trim()).filter(Boolean)
    .flatMap((p) => (/^(<@&\d+>|\d{15,})(\s+(<@&\d+>|\d{15,}))+$/.test(p) ? p.split(/\s+/) : [p]));
  const myTop = topPos(await guild.members.fetchMe()), modTop = topPos(mod), errors = [], roles = [];
  // Without Manage Roles: only the roles a role grant allows (and then their own role's height doesn't matter).
  const granted = mod.permissions.has(PermissionFlags.ManageRoles) ? null : grantable(guild, mod, opts.roleGrants);
  for (const p of parts) {
    const role = findRole(guild, p);
    if (!role) errors.push(`No role matches \`${p.slice(0, 100)}\` (use its exact name or ID if several start with it).`);
    else if (granted && !granted.has(role.id)) errors.push(`You can't ${name === 'ra' ? 'give' : 'take'} **${role.name}**: you don't have Manage Roles, and no role grant lets you.`);
    else if (!granted && role.position >= modTop) errors.push(`**${role.name}** is equal to or above your highest role.`);
    else if (role.position >= myTop) errors.push(`I can't manage **${role.name}**: it's equal to or above my highest role.`);
    else if (name === 'ra' && target.roles.roleIds.includes(role.id)) errors.push(`**${tag}** already has **${role.name}**.`);
    else if (name === 'rr' && !target.roles.roleIds.includes(role.id)) errors.push(`**${tag}** doesn't have **${role.name}**.`);
    else if (!roles.some((r) => r.id === role.id)) roles.push(role);
  }
  const failed = errors.map((e) => `❌ ${e}`).join('\n');
  if (!roles.length) return { error: failed };
  for (const role of roles) await (name === 'ra' ? target.roles.add(role.id) : target.roles.remove(role.id));
  if (name === 'ra') {
    noteRoles(guild.id, targetId, roles.map((r) => r.id), mod.id); // for %l: who gave it
    cancelRoles(guild.id, targetId, roles.map((r) => r.id)); // given again: an earlier end no longer counts
    if (until) addTimer({ type: 'role', guild: guild.id, at: until, user: targetId, roles: roles.map((r) => r.id) });
  }
  const list = roles.map((r) => `**${r.name}**`).join(', '), roleName = roles.map((r) => r.name).join(', ');
  const at = logAction(guild.id, targetId, { action: name, roles: roles.map((r) => r.id), roleName, by: mod.id }); // for %l
  return {
    text: `${name === 'ra' ? `✅ Gave ${list} to **${tag}**${until ? `; it ends ${stamp(until)}` : ''}.` : `➖ Took ${list} from **${tag}**.`}${failed ? `\n${failed}` : ''}`.slice(0, 2000),
    rec: { action: name, target: targetId, tag, roles: roles.map((r) => r.id), roleName, at },
  };
}
