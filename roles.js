// %r: role info, a member's roles, or every role. %ra / %rr: give or take a role.
import { PermissionFlags, parseUserMention } from '@fluxerjs/core';

const topPos = (m) => (m.guild.ownerId === m.id ? Infinity : Math.max(0, ...m.roles.cache.map((r) => r.position)));
const byPos = (a, b) => b.position - a.position;

/** A role by <@&id>, ID or name (exact, else the only one starting with it; any case). Never @everyone. */
export function findRole(guild, text) {
  const roles = [...guild.roles.values()].filter((r) => r.id !== guild.id);
  const id = text.match(/^<@&(\d+)>$/)?.[1] ?? text, t = text.toLowerCase();
  const starts = roles.filter((r) => r.name?.toLowerCase().startsWith(t));
  return roles.find((r) => r.id === id) ?? roles.find((r) => r.name?.toLowerCase() === t) ?? (starts.length === 1 ? starts[0] : null);
}

function roleInfo(role) {
  const bits = BigInt(role.permissions?.bitfield ?? 0);
  const perms = bits & PermissionFlags.Administrator ? ['Administrator (all)']
    : Object.entries(PermissionFlags).filter(([, b]) => (bits & b) === b && b).map(([n]) => n);
  return [`🎭 **${role.name}** (\`${role.id}\`)`,
    `Color: ${role.color ? `#${role.color.toString(16).padStart(6, '0')}` : 'none'} · Position: ${role.position} · Hoisted: ${role.hoist ? 'yes' : 'no'} · Mentionable: ${role.mentionable ? 'yes' : 'no'}`,
    `Permissions: ${perms.join(', ') || 'none'}`].join('\n').slice(0, 2000);
}

/**
 * %r [user | role], %ra <user> <role>, %rr <user> <role>. Returns { text } (to post), { error }, and for a change
 * `rec` (for %u).
 */
export async function roleCommand(message, name, args, replied, mod, PREFIX) {
  const guild = message.guild;
  let targetId = parseUserMention(args[0] ?? '');
  if (targetId) args = args.slice(1);
  else if (!args.length || name !== 'r') targetId = replied?.author?.id ?? null;
  const roleText = args.join(' ').trim();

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
  const tag = target.user.username;
  if (name === 'r') {
    const names = [...target.roles.cache.values()].sort(byPos).map((r) => r.name);
    return { text: `🎭 **${tag}** has ${names.length} role(s): ${names.join(', ') || 'none'}`.slice(0, 2000), member: target };
  }

  if (!roleText) return { error: usage };
  const role = findRole(guild, roleText);
  if (!role) return { error: `❌ No role matches \`${roleText.slice(0, 100)}\` (use its exact name or ID if several start with it).` };
  if (role.position >= topPos(mod)) return { error: `❌ **${role.name}** is equal to or above your highest role.` };
  if (role.position >= topPos(await guild.members.fetchMe())) return { error: `❌ I can't manage **${role.name}**: it's equal to or above my highest role.` };
  const has = target.roles.roleIds.includes(role.id);
  if (name === 'ra' && has) return { error: `❌ **${tag}** already has **${role.name}**.` };
  if (name === 'rr' && !has) return { error: `❌ **${tag}** doesn't have **${role.name}**.` };
  await (name === 'ra' ? target.roles.add(role.id) : target.roles.remove(role.id));
  return {
    text: name === 'ra' ? `✅ Gave **${role.name}** to **${tag}**.` : `➖ Took **${role.name}** from **${tag}**.`,
    rec: { action: name, target: targetId, tag, role: role.id, roleName: role.name },
  };
}
